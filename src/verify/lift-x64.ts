/**
 * Two-tier x86-64 lifter and decoder semantic-field cross-check (Step 2).
 *
 * `liftX64Insn` translates a `DecodedInsn` from `decode-x64.ts` into `LiftedInsn`:
 *   - `tier: "exact"` for core scalar integer, memory, stack, flag, and control-flow ops.
 *   - `tier: "havoc"` for unmodeled instructions (SSE/AVX float and vector ops, syscall,
 *     cpuid, widening mul/div, bit-scan, bit-test, atomic/lock, and string ops), emitting
 *     explicit `touch`, `havocReg`, `havocMem`, `havocFlags`, and `sideEffect` statements.
 *
 * `deriveDecodedSemantics` computes `DecodedInsn`'s semantic fields purely from the lifted
 * IR statements, and `assertLifterMatchesDecoder` asserts equality against `DecodedInsn`.
 */
import type {
  BranchKind,
  DecodedInsn,
  FlagEffect,
  MemAccess,
  OperandWidth,
  RegisterWidth,
  SubRegKind,
} from "../arch/insn.ts";
import { normalizeReg } from "./isa-profile.ts";
import {
  u64FromLoHi,
  u64FromSignedInt,
  type DerivedDecodedSemantics,
  type IrAddr,
  type IrBinOp,
  type IrExpr,
  type IrFlagSpec,
  type IrRegPlace,
  type IrStmt,
  type LiftedInsn,
  type U64Word,
} from "./ir-x64.ts";

function isRegWidth(w: OperandWidth): w is RegisterWidth {
  return w === 8 || w === 16 || w === 32 || w === 64;
}

function defaultSubForWidth(w: OperandWidth): SubRegKind | null {
  if (w === 64) return "full64";
  if (w === 32) return "low32";
  if (w === 16) return "low16";
  if (w === 8) return "low8";
  return null;
}

function makePlace(rawReg: string, width: OperandWidth, sub: SubRegKind | null): IrRegPlace {
  return {
    reg: normalizeReg(rawReg),
    width,
    sub: sub !== null ? sub : defaultSubForWidth(width),
  };
}

function memToAddr(m: MemAccess, nextOffset: number): IrAddr {
  return {
    base: m.base !== null ? normalizeReg(m.base) : null,
    index: m.index !== null ? normalizeReg(m.index) : null,
    scale: m.scale,
    disp: m.disp,
    ripRelative: m.ripRelative,
    nextOffset,
  };
}

function addrToMem(addr: IrAddr, width: number, kind: MemAccess["kind"]): MemAccess {
  return {
    kind,
    base: addr.base,
    index: addr.index,
    scale: addr.scale,
    disp: addr.disp,
    width,
    ripRelative: addr.ripRelative,
  };
}

/** Parses the trailing 8 little-endian bytes of `bytesHex` (for `mov r64, imm64` when `immediate === null`). */
function parseTailImm64(bytesHex: string): U64Word | null {
  const parts = bytesHex.trim().split(" ");
  if (parts.length < 10) return null;
  let lo = 0;
  let hi = 0;
  for (let i = 0; i < 4; i++) {
    const bLo = parseInt(parts[parts.length - 8 + i] as string, 16);
    const bHi = parseInt(parts[parts.length - 4 + i] as string, 16);
    if (!Number.isInteger(bLo) || !Number.isInteger(bHi)) return null;
    lo = (lo | (bLo << (i * 8))) >>> 0;
    hi = (hi | (bHi << (i * 8))) >>> 0;
  }
  return u64FromLoHi(lo, hi);
}

function immExprFor(insn: DecodedInsn, width: RegisterWidth): IrExpr | null {
  if (insn.immediate !== null) {
    return { kind: "const", width, value: u64FromSignedInt(insn.immediate) };
  }
  if (insn.immediateU32 !== null) {
    return { kind: "const", width, value: u64FromLoHi(insn.immediateU32, 0) };
  }
  if (width === 64 && insn.opName === "mov" && insn.dstReg !== null && insn.srcReg === null && insn.memAccess.length === 0) {
    const w = parseTailImm64(insn.bytesHex);
    if (w !== null) return { kind: "const", width: 64, value: w };
  }
  return null;
}

function liftHavoc(insn: DecodedInsn, reason: string): LiftedInsn {
  const stmts: IrStmt[] = [];
  const memReads: MemAccess[] = [];
  const memWrites: MemAccess[] = [];
  for (let i = 0; i < insn.memAccess.length; i++) {
    const m = insn.memAccess[i] as MemAccess;
    if (m.kind === "read") memReads.push(m);
    else memWrites.push(m);
  }
  const reads: string[] = [];
  for (let i = 0; i < insn.readsRegs.length; i++) {
    const r = normalizeReg(insn.readsRegs[i] as string);
    if (reads.indexOf(r) < 0) reads.push(r);
  }
  if (reads.length > 0 || memReads.length > 0) {
    stmts.push({ kind: "touch", reads, memReads });
  }
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const wReg = normalizeReg(insn.writesRegs[i] as string);
    const isDst = insn.dstReg !== null && normalizeReg(insn.dstReg) === wReg;
    const place: IrRegPlace = {
      reg: wReg,
      width: isDst ? insn.opWidth : 64,
      sub: isDst ? insn.dstSubReg : defaultSubForWidth(64),
    };
    stmts.push({ kind: "havocReg", place, reason });
  }
  for (let i = 0; i < memWrites.length; i++) {
    stmts.push({ kind: "havocMem", access: memWrites[i] as MemAccess, reason });
  }
  if (insn.flagEffect !== "none") {
    stmts.push({ kind: "havocFlags", effect: insn.flagEffect, reason });
  }
  if (insn.opClass === "syscall" || insn.opClass === "cpuid" || insn.opClass === "xgetbv") {
    stmts.push({ kind: "sideEffect", opName: insn.opName, reason });
  }
  return {
    offset: insn.offset,
    length: insn.length,
    bytesHex: insn.bytesHex,
    opClass: insn.opClass,
    opName: insn.opName,
    tier: "havoc",
    havocReasons: [reason],
    stmts,
    opWidth: insn.opWidth,
    srcWidth: insn.srcWidth,
    dstSubReg: insn.dstSubReg,
    srcSubReg: insn.srcSubReg,
  };
}

function makeExact(insn: DecodedInsn, stmts: IrStmt[]): LiftedInsn {
  return {
    offset: insn.offset,
    length: insn.length,
    bytesHex: insn.bytesHex,
    opClass: insn.opClass,
    opName: insn.opName,
    tier: "exact",
    havocReasons: [],
    stmts,
    opWidth: insn.opWidth,
    srcWidth: insn.srcWidth,
    dstSubReg: insn.dstSubReg,
    srcSubReg: insn.srcSubReg,
  };
}

/** Returns the first non-prefix opcode byte from space-separated `bytesHex`, or -1. */
function firstOpcodeByte(bytesHex: string): number {
  const parts = bytesHex.trim().split(" ");
  for (let i = 0; i < parts.length; i++) {
    const b = parseInt(parts[i] as string, 16);
    if (!Number.isInteger(b)) return -1;
    if (b === 0x66 || b === 0xf0 || b === 0xf2 || b === 0xf3 || (b >= 0x40 && b <= 0x4f)) continue;
    return b;
  }
  return -1;
}

/** Lifts one decoded x86-64 instruction into either `exact` or explicit `havoc` IR. */
export function liftX64Insn(insn: DecodedInsn): LiftedInsn {
  const nextOffset = insn.offset + insn.length;

  // Locked atomic RMW instructions and vector/wide instructions lift into explicit `havoc`.
  if (insn.lockPrefix) {
    return liftHavoc(insn, "lock-prefix");
  }
  if (!isRegWidth(insn.opWidth) || !isRegWidth(insn.srcWidth)) {
    return liftHavoc(insn, `vector-width:${insn.opClass}/${insn.opName}`);
  }
  if (
    insn.opClass.startsWith("sse_") ||
    insn.opClass.startsWith("avx") ||
    insn.opClass.startsWith("evex") ||
    insn.opClass === "syscall" ||
    insn.opClass === "cpuid" ||
    insn.opClass === "xgetbv" ||
    insn.opClass === "bitscan" ||
    insn.opClass === "bittest" ||
    insn.opClass === "xadd" ||
    insn.opClass === "cmpxchg" ||
    insn.opClass === "string"
  ) {
    return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
  }

  const w: RegisterWidth = insn.opWidth;
  const sw: RegisterWidth = insn.srcWidth;
  const mem = insn.memAccess.length === 1 ? (insn.memAccess[0] as MemAccess) : null;

  // No-ops and CET landing pad
  if (insn.opClass === "nop" || insn.opClass === "pause" || insn.opClass === "cet_endbr") {
    return makeExact(insn, [{ kind: "nop" }]);
  }

  // Flag bit instructions (`clc`, `stc`, `cld`, `std`)
  if (insn.opClass === "flags") {
    if (insn.opName === "clc") return makeExact(insn, [{ kind: "setFlags", spec: { kind: "setFlag", flag: "cf", value: false } }]);
    if (insn.opName === "stc") return makeExact(insn, [{ kind: "setFlags", spec: { kind: "setFlag", flag: "cf", value: true } }]);
    if (insn.opName === "cld") return makeExact(insn, [{ kind: "setFlags", spec: { kind: "setFlag", flag: "df", value: false } }]);
    if (insn.opName === "std") return makeExact(insn, [{ kind: "setFlags", spec: { kind: "setFlag", flag: "df", value: true } }]);
    return liftHavoc(insn, `unmodeled:flags/${insn.opName}`);
  }

  // Control flow: `ret`, `jmp`, `jcc`, `jmp_indirect`, `call`
  if (insn.opClass === "ret") {
    return makeExact(insn, [{ kind: "ret" }]);
  }
  if (insn.opClass === "jmp" && insn.branchTarget !== null) {
    return makeExact(insn, [{ kind: "branch", branchKind: "jmp", target: insn.branchTarget }]);
  }
  if (insn.opClass === "jcc" && insn.branchTarget !== null && insn.condition !== null) {
    return makeExact(insn, [
      { kind: "jcc", cc: insn.condition, target: insn.branchTarget, fallthrough: nextOffset },
    ]);
  }
  if (insn.opClass === "jmp_indirect") {
    if (insn.srcReg !== null && mem === null) {
      return makeExact(insn, [
        { kind: "branchIndirect", target: { kind: "reg", place: makePlace(insn.srcReg, 64, "full64") } },
      ]);
    }
    if (mem !== null && insn.srcReg === null) {
      return makeExact(insn, [
        { kind: "branchIndirect", target: { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width } },
      ]);
    }
    return liftHavoc(insn, "unmodeled:jmp_indirect");
  }
  if (insn.opClass === "call" && insn.branchTarget !== null) {
    return makeExact(insn, [{ kind: "call", target: insn.branchTarget, returnOffset: nextOffset }]);
  }

  // Stack `push` / `pop`
  if (insn.opClass === "push" && insn.readsRegs.length === 1 && mem !== null) {
    const srcReg = insn.readsRegs[0] as string;
    return makeExact(insn, [
      { kind: "push", value: { kind: "reg", place: makePlace(srcReg, 64, "full64") }, width: 8 },
    ]);
  }
  if (insn.opClass === "pop" && insn.dstReg !== null && mem !== null) {
    return makeExact(insn, [
      { kind: "pop", dst: makePlace(insn.dstReg, 64, "full64"), width: 8 },
    ]);
  }

  // `lea dst, [addr]` (64-bit effective address only; 0x67 addr32 overrides are not exact-lifted)
  if (insn.opClass === "lea" && insn.dstReg !== null && mem !== null && insn.addr32 !== true) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    return makeExact(insn, [
      { kind: "writeReg", place: dst, value: { kind: "lea", addr: memToAddr(mem, nextOffset), width: w } },
    ]);
  }

  // `mov`
  if (insn.opClass === "mov") {
    if (insn.dstReg !== null && insn.srcReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const src = makePlace(insn.srcReg, sw, insn.srcSubReg);
      return makeExact(insn, [{ kind: "writeReg", place: dst, value: { kind: "reg", place: src } }]);
    }
    if (insn.dstReg !== null && insn.srcReg === null && mem !== null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width } },
      ]);
    }
    if (insn.dstReg === null && insn.srcReg !== null && mem !== null) {
      const src = makePlace(insn.srcReg, sw, insn.srcSubReg);
      return makeExact(insn, [
        { kind: "store", addr: memToAddr(mem, nextOffset), width: mem.width, value: { kind: "reg", place: src } },
      ]);
    }
    if (insn.dstReg !== null && insn.srcReg === null && mem === null) {
      const imm = immExprFor(insn, w);
      if (imm !== null) {
        const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
        return makeExact(insn, [{ kind: "writeReg", place: dst, value: imm }]);
      }
    }
    if (insn.dstReg === null && insn.srcReg === null && mem !== null) {
      const imm = immExprFor(insn, w);
      if (imm !== null) {
        return makeExact(insn, [{ kind: "store", addr: memToAddr(mem, nextOffset), width: mem.width, value: imm }]);
      }
    }
    return liftHavoc(insn, "unmodeled:mov");
  }

  // `movzx` / `movsx`
  if ((insn.opClass === "movzx" || insn.opClass === "movsx") && insn.dstReg !== null) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    let srcExpr: IrExpr | null = null;
    if (insn.srcReg !== null && mem === null) {
      srcExpr = { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) };
    } else if (mem !== null && insn.srcReg === null) {
      srcExpr = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
    }
    if (srcExpr !== null) {
      const extExpr: IrExpr =
        insn.opClass === "movzx"
          ? { kind: "zext", fromWidth: sw, toWidth: w, x: srcExpr }
          : { kind: "sext", fromWidth: sw, toWidth: w, x: srcExpr };
      return makeExact(insn, [{ kind: "writeReg", place: dst, value: extExpr }]);
    }
    return liftHavoc(insn, `unmodeled:${insn.opClass}`);
  }

  // `bswap`
  if (insn.opClass === "bswap" && insn.dstReg !== null && (w === 32 || w === 64)) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    return makeExact(insn, [
      { kind: "writeReg", place: dst, value: { kind: "unop", op: "bswap", width: w, x: { kind: "reg", place: dst } } },
    ]);
  }

  // `cwd` / `cdq` / `cqo`
  if (insn.opClass === "cdq" && (w === 16 || w === 32 || w === 64)) {
    const sub = defaultSubForWidth(w);
    const raxPlace = makePlace("rax", w, sub);
    const rdxPlace = makePlace("rdx", w, sub);
    const shiftAmt: IrExpr = { kind: "const", width: 8, value: u64FromLoHi(w - 1, 0) };
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: rdxPlace,
        value: { kind: "binop", op: "sar", width: w, a: { kind: "reg", place: raxPlace }, b: shiftAmt },
      },
    ]);
  }

  // `setcc`
  if (insn.opClass === "setcc" && insn.condition !== null && w === 8) {
    const val: IrExpr = { kind: "cond", cc: insn.condition };
    if (insn.dstReg !== null && mem === null) {
      return makeExact(insn, [{ kind: "writeReg", place: makePlace(insn.dstReg, 8, insn.dstSubReg), value: val }]);
    }
    if (mem !== null && insn.dstReg === null) {
      return makeExact(insn, [{ kind: "store", addr: memToAddr(mem, nextOffset), width: mem.width, value: val }]);
    }
    return liftHavoc(insn, "unmodeled:setcc");
  }

  // `cmovcc`
  if (insn.opClass === "cmovcc" && insn.dstReg !== null && insn.condition !== null) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    let srcExpr: IrExpr | null = null;
    if (insn.srcReg !== null && mem === null) {
      srcExpr = { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) };
    } else if (mem !== null && insn.srcReg === null) {
      srcExpr = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
    }
    if (srcExpr !== null) {
      // Architectural x86-64 rule: `cmovcc dst, [mem]` always reads the memory operand
      // unconditionally (faulting on an invalid address even when `cc` is false).
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: srcExpr },
        {
          kind: "writeReg",
          place: dst,
          value: {
            kind: "select",
            width: w,
            cc: insn.condition,
            ifTrue: { kind: "tmp", id: 0, width: w },
            ifFalse: { kind: "reg", place: dst },
          },
        },
      ]);
    }
    return liftHavoc(insn, "unmodeled:cmovcc");
  }

  // `xchg`
  if (insn.opClass === "xchg") {
    if (insn.dstReg !== null && insn.srcReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const src = makePlace(insn.srcReg, sw, insn.srcSubReg);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "reg", place: src } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
        { kind: "writeReg", place: src, value: { kind: "tmp", id: 0, width: w } },
      ]);
    }
    if (insn.dstReg !== null && insn.srcReg === null && mem !== null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const addr = memToAddr(mem, nextOffset);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "load", addr, width: mem.width } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
        { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 0, width: w } },
      ]);
    }
    return liftHavoc(insn, "unmodeled:xchg");
  }

  // `cmp` / `test`
  if (insn.opClass === "cmp" || insn.opClass === "test") {
    let lhs: IrExpr | null = null;
    let rhs: IrExpr | null = null;
    if (insn.dstReg !== null && insn.srcReg !== null && mem === null) {
      lhs = { kind: "reg", place: makePlace(insn.dstReg, w, insn.dstSubReg) };
      rhs = { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) };
    } else if (insn.dstReg !== null && insn.srcReg === null && mem !== null) {
      lhs = { kind: "reg", place: makePlace(insn.dstReg, w, insn.dstSubReg) };
      rhs = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
    } else if (insn.dstReg === null && insn.srcReg !== null && mem !== null) {
      lhs = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
      rhs = { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) };
    } else if (insn.dstReg !== null && insn.srcReg === null && mem === null) {
      lhs = { kind: "reg", place: makePlace(insn.dstReg, w, insn.dstSubReg) };
      rhs = immExprFor(insn, w);
    } else if (insn.dstReg === null && insn.srcReg === null && mem !== null) {
      lhs = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
      rhs = immExprFor(insn, w);
    }
    if (lhs !== null && rhs !== null) {
      const spec: IrFlagSpec =
        insn.opClass === "cmp"
          ? { kind: "cmp", width: w, lhs, rhs }
          : { kind: "test", width: w, lhs, rhs };
      return makeExact(insn, [{ kind: "setFlags", spec }]);
    }
    return liftHavoc(insn, `unmodeled:${insn.opClass}`);
  }

  // `alu`: `add`, `sub`, `and`, `or`, `xor`
  if (
    insn.opClass === "alu" &&
    (insn.opName === "add" || insn.opName === "sub" || insn.opName === "and" || insn.opName === "or" || insn.opName === "xor")
  ) {
    const aluOp = insn.opName;
    if (insn.dstReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const rhs: IrExpr | null =
        insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : immExprFor(insn, w);
      if (rhs !== null) {
        const lhs: IrExpr = { kind: "reg", place: dst };
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: lhs },
          { kind: "let", id: 1, width: w, expr: rhs },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: aluOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
          { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "alu", op: aluOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
    } else if (insn.dstReg !== null && mem !== null && insn.srcReg === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const addr = memToAddr(mem, nextOffset);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "load", addr, width: mem.width } },
        { kind: "let", id: 2, width: w, expr: { kind: "binop", op: aluOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
        { kind: "setFlags", spec: { kind: "alu", op: aluOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
      ]);
    } else if (insn.dstReg === null && mem !== null) {
      const addr = memToAddr(mem, nextOffset);
      const rhs: IrExpr | null =
        insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : immExprFor(insn, w);
      if (rhs !== null) {
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "let", id: 1, width: w, expr: rhs },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: aluOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
          { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "alu", op: aluOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
    }
    return liftHavoc(insn, `unmodeled:alu/${insn.opName}`);
  }

  // `inc` / `dec`
  if (insn.opClass === "incdec" && (insn.opName === "inc" || insn.opName === "dec")) {
    const binOp: IrBinOp = insn.opName === "inc" ? "add" : "sub";
    const one: IrExpr = { kind: "const", width: w, value: u64FromLoHi(1, 0) };
    if (insn.dstReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "binop", op: binOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: one } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
        { kind: "setFlags", spec: { kind: "incdec", op: insn.opName, width: w, before: { kind: "tmp", id: 0, width: w }, result: { kind: "tmp", id: 1, width: w } } },
      ]);
    }
    if (insn.dstReg === null && mem !== null) {
      const addr = memToAddr(mem, nextOffset);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
        { kind: "let", id: 1, width: w, expr: { kind: "binop", op: binOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: one } },
        { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 1, width: w } },
        { kind: "setFlags", spec: { kind: "incdec", op: insn.opName, width: w, before: { kind: "tmp", id: 0, width: w }, result: { kind: "tmp", id: 1, width: w } } },
      ]);
    }
    return liftHavoc(insn, `unmodeled:incdec/${insn.opName}`);
  }

  // `unary`: `neg`, `not` (exact); `mul`, `div`, `idiv`, 1-op `imul` (havoc)
  if (insn.opClass === "unary") {
    if (insn.opName === "not") {
      if (insn.dstReg !== null && mem === null) {
        const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
        return makeExact(insn, [
          { kind: "writeReg", place: dst, value: { kind: "unop", op: "not", width: w, x: { kind: "reg", place: dst } } },
        ]);
      }
      if (insn.dstReg === null && mem !== null) {
        const addr = memToAddr(mem, nextOffset);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "store", addr, width: mem.width, value: { kind: "unop", op: "not", width: w, x: { kind: "tmp", id: 0, width: w } } },
        ]);
      }
    }
    if (insn.opName === "neg") {
      const zero: IrExpr = { kind: "const", width: w, value: u64FromLoHi(0, 0) };
      if (insn.dstReg !== null && mem === null) {
        const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
          { kind: "let", id: 1, width: w, expr: { kind: "unop", op: "neg", width: w, x: { kind: "tmp", id: 0, width: w } } },
          { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
          { kind: "setFlags", spec: { kind: "alu", op: "neg", width: w, lhs: zero, rhs: { kind: "tmp", id: 0, width: w }, result: { kind: "tmp", id: 1, width: w } } },
        ]);
      }
      if (insn.dstReg === null && mem !== null) {
        const addr = memToAddr(mem, nextOffset);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "let", id: 1, width: w, expr: { kind: "unop", op: "neg", width: w, x: { kind: "tmp", id: 0, width: w } } },
          { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 1, width: w } },
          { kind: "setFlags", spec: { kind: "alu", op: "neg", width: w, lhs: zero, rhs: { kind: "tmp", id: 0, width: w }, result: { kind: "tmp", id: 1, width: w } } },
        ]);
      }
    }
    return liftHavoc(insn, `unmodeled:unary/${insn.opName}`);
  }

  // `shift` / `rotate`: `shl`, `shr`, `sar`, `rol`, `ror`
  if (
    (insn.opClass === "shift" || insn.opClass === "rotate") &&
    (insn.opName === "shl" || insn.opName === "shr" || insn.opName === "sar" || insn.opName === "rol" || insn.opName === "ror")
  ) {
    const shOp = insn.opName;
    const opc = firstOpcodeByte(insn.bytesHex);
    const isClForm = opc === 0xd2 || opc === 0xd3;
    const countExpr: IrExpr | null =
      insn.immediate !== null
        ? { kind: "const", width: 8, value: u64FromLoHi(insn.immediate & 0xff, 0) }
        : isClForm
          ? { kind: "reg", place: makePlace("rcx", 8, "low8") }
          : opc === 0xd0 || opc === 0xd1
            ? { kind: "const", width: 8, value: u64FromLoHi(1, 0) }
            : null;
    if (countExpr !== null) {
      if (insn.dstReg !== null && mem === null) {
        const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
          { kind: "let", id: 1, width: 8, expr: countExpr },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: shOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: 8 } } },
          { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "shift", op: shOp, width: w, before: { kind: "tmp", id: 0, width: w }, count: { kind: "tmp", id: 1, width: 8 }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
      if (insn.dstReg === null && mem !== null) {
        const addr = memToAddr(mem, nextOffset);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "let", id: 1, width: 8, expr: countExpr },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: shOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: 8 } } },
          { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "shift", op: shOp, width: w, before: { kind: "tmp", id: 0, width: w }, count: { kind: "tmp", id: 1, width: 8 }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
    }
    return liftHavoc(insn, `unmodeled:shift/${insn.opName}`);
  }

  // `imul` (2-operand and 3-operand exact; 1-operand widening falls through to havoc)
  if (insn.opClass === "imul" && insn.dstReg !== null) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    let lhs: IrExpr | null = null;
    let rhs: IrExpr | null = null;
    if (insn.immediate !== null) {
      // 3-operand `imul dst, src/mem, imm`
      lhs =
        insn.srcReg !== null && mem === null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : mem !== null && insn.srcReg === null
            ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
            : null;
      rhs = immExprFor(insn, w);
    } else {
      // 2-operand `imul dst, src/mem`
      lhs = { kind: "reg", place: dst };
      rhs =
        insn.srcReg !== null && mem === null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : mem !== null && insn.srcReg === null
            ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
            : null;
    }
    if (lhs !== null && rhs !== null) {
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: lhs },
        { kind: "let", id: 1, width: w, expr: rhs },
        { kind: "let", id: 2, width: w, expr: { kind: "binop", op: "imul", width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
        { kind: "setFlags", spec: { kind: "imul", width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
      ]);
    }
  }

  return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
}

export function liftX64Insns(insns: readonly DecodedInsn[]): LiftedInsn[] {
  const out: LiftedInsn[] = [];
  for (let i = 0; i < insns.length; i++) {
    out.push(liftX64Insn(insns[i] as DecodedInsn));
  }
  return out;
}

function addUnique(list: string[], item: string): void {
  if (list.indexOf(item) < 0) list.push(item);
}

function sameMemLocation(a: MemAccess, b: MemAccess): boolean {
  return (
    a.base === b.base &&
    a.index === b.index &&
    a.scale === b.scale &&
    a.disp === b.disp &&
    a.width === b.width &&
    a.ripRelative === b.ripRelative
  );
}

function recordMemAccess(list: MemAccess[], access: MemAccess): void {
  for (let i = 0; i < list.length; i++) {
    const cur = list[i] as MemAccess;
    if (sameMemLocation(cur, access)) {
      if (cur.kind !== access.kind) {
        list[i] = { ...cur, kind: "readwrite" };
      }
      return;
    }
  }
  list.push(access);
}

function collectAddrReads(addr: IrAddr, reads: string[]): void {
  if (addr.base !== null && !addr.ripRelative && addr.base !== "rip") {
    addUnique(reads, addr.base);
  }
  if (addr.index !== null) {
    addUnique(reads, addr.index);
  }
}

function collectExprSemantics(expr: IrExpr, reads: string[], mems: MemAccess[], leaWidthBytes: number): void {
  switch (expr.kind) {
    case "const":
    case "tmp":
    case "cond":
      return;
    case "reg":
      addUnique(reads, expr.place.reg);
      return;
    case "load":
      collectAddrReads(expr.addr, reads);
      recordMemAccess(mems, addrToMem(expr.addr, expr.width, "read"));
      return;
    case "lea":
      collectAddrReads(expr.addr, reads);
      recordMemAccess(mems, addrToMem(expr.addr, leaWidthBytes, "read"));
      return;
    case "unop":
      collectExprSemantics(expr.x, reads, mems, leaWidthBytes);
      return;
    case "binop":
      collectExprSemantics(expr.a, reads, mems, leaWidthBytes);
      collectExprSemantics(expr.b, reads, mems, leaWidthBytes);
      return;
    case "zext":
    case "sext":
      collectExprSemantics(expr.x, reads, mems, leaWidthBytes);
      return;
    case "select":
      collectExprSemantics(expr.ifTrue, reads, mems, leaWidthBytes);
      collectExprSemantics(expr.ifFalse, reads, mems, leaWidthBytes);
      return;
  }
}

function flagEffectOfSpec(spec: IrFlagSpec): FlagEffect {
  switch (spec.kind) {
    case "none": return "none";
    case "cmp": return "cmp";
    case "test": return "test";
    case "incdec": return "zero_only";
    case "alu":
      return spec.op === "and" || spec.op === "or" || spec.op === "xor" ? "zero_only" : "clobber";
    case "shift":
    case "imul":
    case "setFlag":
      return "clobber";
  }
}

function mergeFlagEffect(a: FlagEffect, b: FlagEffect): FlagEffect {
  if (a === "none") return b;
  if (b === "none") return a;
  if (a === b) return a;
  return "clobber";
}

/**
 * Derives `DecodedInsn`'s semantic summary fields purely from the lifted IR statements.
 * Used by `assertLifterMatchesDecoder` to prove the lifter and decoder stay in exact agreement.
 */
export function deriveDecodedSemantics(lifted: LiftedInsn): DerivedDecodedSemantics {
  const readsRegs: string[] = [];
  const writesRegs: string[] = [];
  const memAccess: MemAccess[] = [];
  let flagEffect: FlagEffect = "none";
  let stackDelta = 0;
  let terminates = false;
  let conditional = false;
  let branchKind: BranchKind | null = null;
  let branchTarget: number | null = null;
  let condition: string | null = null;

  const leaWidthBytes = lifted.opWidth === 16 ? 2 : lifted.opWidth === 32 ? 4 : 8;

  for (let i = 0; i < lifted.stmts.length; i++) {
    const stmt = lifted.stmts[i] as IrStmt;
    switch (stmt.kind) {
      case "let":
        collectExprSemantics(stmt.expr, readsRegs, memAccess, leaWidthBytes);
        break;
      case "writeReg":
        collectExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        if (stmt.value.kind === "cond" || stmt.value.kind === "select") {
          condition = stmt.value.cc;
        }
        addUnique(writesRegs, stmt.place.reg);
        break;
      case "store":
        collectAddrReads(stmt.addr, readsRegs);
        collectExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        if (stmt.value.kind === "cond") {
          condition = stmt.value.cc;
        }
        recordMemAccess(memAccess, addrToMem(stmt.addr, stmt.width, "write"));
        break;
      case "setFlags":
        if (stmt.spec.kind === "cmp" || stmt.spec.kind === "test") {
          collectExprSemantics(stmt.spec.lhs, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.rhs, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "alu" || stmt.spec.kind === "imul") {
          collectExprSemantics(stmt.spec.lhs, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.rhs, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "incdec") {
          collectExprSemantics(stmt.spec.before, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "shift") {
          collectExprSemantics(stmt.spec.before, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.count, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        }
        flagEffect = mergeFlagEffect(flagEffect, flagEffectOfSpec(stmt.spec));
        break;
      case "push":
        collectExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        stackDelta -= stmt.width;
        recordMemAccess(memAccess, {
          kind: "write",
          base: "rsp",
          index: null,
          scale: 1,
          disp: -stmt.width,
          width: stmt.width,
          ripRelative: false,
        });
        break;
      case "pop":
        addUnique(writesRegs, stmt.dst.reg);
        stackDelta += stmt.width;
        recordMemAccess(memAccess, {
          kind: "read",
          base: "rsp",
          index: null,
          scale: 1,
          disp: 0,
          width: stmt.width,
          ripRelative: false,
        });
        break;
      case "branch":
        branchKind = stmt.branchKind;
        branchTarget = stmt.target;
        terminates = true;
        break;
      case "branchIndirect":
        collectExprSemantics(stmt.target, readsRegs, memAccess, leaWidthBytes);
        branchKind = "jmp";
        branchTarget = null;
        terminates = true;
        break;
      case "jcc":
        branchKind = "jcc";
        branchTarget = stmt.target;
        condition = stmt.cc;
        conditional = true;
        break;
      case "call":
        branchKind = "call";
        branchTarget = stmt.target;
        flagEffect = mergeFlagEffect(flagEffect, "clobber");
        break;
      case "ret":
        terminates = true;
        break;
      case "nop":
        break;
      case "touch":
        for (let k = 0; k < stmt.reads.length; k++) {
          addUnique(readsRegs, stmt.reads[k] as string);
        }
        for (let k = 0; k < stmt.memReads.length; k++) {
          recordMemAccess(memAccess, stmt.memReads[k] as MemAccess);
        }
        break;
      case "havocReg":
        addUnique(writesRegs, stmt.place.reg);
        break;
      case "havocMem":
        recordMemAccess(memAccess, stmt.access);
        break;
      case "havocFlags":
        flagEffect = mergeFlagEffect(flagEffect, stmt.effect);
        break;
      case "sideEffect":
        break;
    }
  }

  return {
    readsRegs,
    writesRegs,
    memAccess,
    flagEffect,
    stackDelta,
    terminates,
    conditional,
    branchKind,
    branchTarget,
    condition,
    opWidth: lifted.opWidth,
    srcWidth: lifted.srcWidth,
    dstSubReg: lifted.dstSubReg,
    srcSubReg: lifted.srcSubReg,
  };
}

function canonicalSet(regs: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < regs.length; i++) {
    const c = normalizeReg(regs[i] as string);
    if (out.indexOf(c) < 0) out.push(c);
  }
  out.sort();
  return out;
}

function equalStringLists(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function memAccessEqual(a: MemAccess, b: MemAccess): boolean {
  return (
    a.kind === b.kind &&
    a.base === b.base &&
    a.index === b.index &&
    a.scale === b.scale &&
    a.disp === b.disp &&
    a.width === b.width &&
    a.ripRelative === b.ripRelative
  );
}

/**
 * Asserts exact semantic-field equality between `deriveDecodedSemantics(lifted)` and `insn`.
 * Returns every mismatch found (empty / `ok: true` when identical).
 */
export function assertLifterMatchesDecoder(
  insn: DecodedInsn,
  lifted: LiftedInsn,
): { ok: true } | { ok: false; mismatches: string[] } {
  const derived = deriveDecodedSemantics(lifted);
  const mismatches: string[] = [];

  const decReads = canonicalSet(insn.readsRegs);
  const irReads = canonicalSet(derived.readsRegs);
  if (!equalStringLists(decReads, irReads)) {
    mismatches.push(`readsRegs: decoder=[${decReads.join(",")}] vs ir=[${irReads.join(",")}]`);
  }

  const decWrites = canonicalSet(insn.writesRegs);
  const irWrites = canonicalSet(derived.writesRegs);
  if (!equalStringLists(decWrites, irWrites)) {
    mismatches.push(`writesRegs: decoder=[${decWrites.join(",")}] vs ir=[${irWrites.join(",")}]`);
  }

  if (insn.memAccess.length !== derived.memAccess.length) {
    mismatches.push(
      `memAccess.length: decoder=${String(insn.memAccess.length)} vs ir=${String(derived.memAccess.length)}`,
    );
  } else {
    for (let i = 0; i < insn.memAccess.length; i++) {
      const dm = insn.memAccess[i] as MemAccess;
      const im = derived.memAccess[i] as MemAccess;
      if (!memAccessEqual(dm, im)) {
        mismatches.push(`memAccess[${String(i)}]: decoder=${JSON.stringify(dm)} vs ir=${JSON.stringify(im)}`);
      }
    }
  }

  if (insn.flagEffect !== derived.flagEffect) {
    mismatches.push(`flagEffect: decoder=${insn.flagEffect} vs ir=${derived.flagEffect}`);
  }
  if (insn.stackDelta !== derived.stackDelta) {
    mismatches.push(`stackDelta: decoder=${String(insn.stackDelta)} vs ir=${String(derived.stackDelta)}`);
  }
  if (insn.terminates !== derived.terminates) {
    mismatches.push(`terminates: decoder=${String(insn.terminates)} vs ir=${String(derived.terminates)}`);
  }
  if (insn.conditional !== derived.conditional) {
    mismatches.push(`conditional: decoder=${String(insn.conditional)} vs ir=${String(derived.conditional)}`);
  }
  if (insn.branchKind !== derived.branchKind) {
    mismatches.push(`branchKind: decoder=${String(insn.branchKind)} vs ir=${String(derived.branchKind)}`);
  }
  if (insn.branchTarget !== derived.branchTarget) {
    mismatches.push(`branchTarget: decoder=${String(insn.branchTarget)} vs ir=${String(derived.branchTarget)}`);
  }
  if (insn.condition !== derived.condition) {
    mismatches.push(`condition: decoder=${String(insn.condition)} vs ir=${String(derived.condition)}`);
  }
  if (insn.opWidth !== derived.opWidth) {
    mismatches.push(`opWidth: decoder=${String(insn.opWidth)} vs ir=${String(derived.opWidth)}`);
  }
  if (insn.srcWidth !== derived.srcWidth) {
    mismatches.push(`srcWidth: decoder=${String(insn.srcWidth)} vs ir=${String(derived.srcWidth)}`);
  }
  if (insn.dstSubReg !== derived.dstSubReg) {
    mismatches.push(`dstSubReg: decoder=${String(insn.dstSubReg)} vs ir=${String(derived.dstSubReg)}`);
  }
  if (insn.srcSubReg !== derived.srcSubReg) {
    mismatches.push(`srcSubReg: decoder=${String(insn.srcSubReg)} vs ir=${String(derived.srcSubReg)}`);
  }

  return mismatches.length === 0 ? { ok: true } : { ok: false, mismatches };
}

/** Lifts an instruction stream and fails closed on any semantic-field disagreement with `decodeLeaf`. */
export function liftAndCheckX64(
  insns: readonly DecodedInsn[],
):
  | { ok: true; lifted: LiftedInsn[] }
  | { ok: false; offset: number; opName: string; mismatches: string[] } {
  const lifted: LiftedInsn[] = [];
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const item = liftX64Insn(insn);
    const checked = assertLifterMatchesDecoder(insn, item);
    if (!checked.ok) {
      return { ok: false, offset: insn.offset, opName: insn.opName, mismatches: checked.mismatches };
    }
    lifted.push(item);
  }
  return { ok: true, lifted };
}

/**
 * Exhaustive list of every `exact`-tier x86-64 instruction form produced by `liftX64Insn`.
 * Step 3 (model vs real CPU) verifies every single form ID against real hardware so no
 * modeled form can be left untested.
 */
export const EXACT_X64_FORM_IDS: readonly string[] = [
  "nop",
  "pause",
  "cet_endbr",
  "flags/clc",
  "flags/stc",
  "flags/cld",
  "flags/std",
  "mov/r8_r8",
  "mov/h8_h8",
  "mov/r16_r16",
  "mov/r32_r32",
  "mov/r64_r64",
  "mov/r8_m8",
  "mov/r16_m16",
  "mov/r32_m32",
  "mov/r64_m64",
  "mov/m8_r8",
  "mov/m16_r16",
  "mov/m32_r32",
  "mov/m64_r64",
  "mov/r8_imm",
  "mov/h8_imm",
  "mov/r16_imm",
  "mov/r32_imm",
  "mov/r64_imm",
  "mov/m8_imm",
  "mov/m16_imm",
  "mov/m32_imm",
  "mov/m64_imm",
  "movzx/r_r8",
  "movzx/r_r16",
  "movzx/r_m8",
  "movzx/r_m16",
  "movsx/r_r8",
  "movsx/r_r16",
  "movsx/r_r32",
  "movsx/r_m8",
  "movsx/r_m16",
  "movsx/r_m32",
  "lea/r32_m",
  "lea/r64_m",
  "xchg/r8_r8",
  "xchg/r16_r16",
  "xchg/r32_r32",
  "xchg/r64_r64",
  "bswap/r32",
  "bswap/r64",
  "cdq/cwd",
  "cdq/cdq",
  "cdq/cqo",
  "alu/add_r8_r8",
  "alu/add_r16_r16",
  "alu/add_r32_r32",
  "alu/add_r64_r64",
  "alu/add_r_imm",
  "alu/add_r_m",
  "alu/add_m_r",
  "alu/add_m_imm",
  "alu/sub_r8_r8",
  "alu/sub_r16_r16",
  "alu/sub_r32_r32",
  "alu/sub_r64_r64",
  "alu/sub_r_imm",
  "alu/sub_r_m",
  "alu/sub_m_r",
  "alu/sub_m_imm",
  "alu/and_r8_r8",
  "alu/and_r16_r16",
  "alu/and_r32_r32",
  "alu/and_r64_r64",
  "alu/and_r_imm",
  "alu/and_r_m",
  "alu/and_m_r",
  "alu/and_m_imm",
  "alu/or_r8_r8",
  "alu/or_r16_r16",
  "alu/or_r32_r32",
  "alu/or_r64_r64",
  "alu/or_r_imm",
  "alu/or_r_m",
  "alu/or_m_r",
  "alu/or_m_imm",
  "alu/xor_r8_r8",
  "alu/xor_r16_r16",
  "alu/xor_r32_r32",
  "alu/xor_r64_r64",
  "alu/xor_r_imm",
  "alu/xor_r_m",
  "alu/xor_m_r",
  "alu/xor_m_imm",
  "cmp/r8_r8",
  "cmp/r16_r16",
  "cmp/r32_r32",
  "cmp/r64_r64",
  "cmp/r_imm",
  "cmp/r_m",
  "cmp/m_r",
  "cmp/m_imm",
  "test/r8_r8",
  "test/r16_r16",
  "test/r32_r32",
  "test/r64_r64",
  "test/r_imm",
  "test/m_r",
  "test/m_imm",
  "incdec/inc_r8",
  "incdec/inc_h8",
  "incdec/inc_r16",
  "incdec/inc_r32",
  "incdec/inc_r64",
  "incdec/inc_m",
  "incdec/dec_r8",
  "incdec/dec_r16",
  "incdec/dec_r32",
  "incdec/dec_r64",
  "incdec/dec_m",
  "unary/neg_r8",
  "unary/neg_r16",
  "unary/neg_r32",
  "unary/neg_r64",
  "unary/neg_m",
  "unary/not_r8",
  "unary/not_r16",
  "unary/not_r32",
  "unary/not_r64",
  "unary/not_m",
  "shift/shl_r8_cl",
  "shift/shl_r16_cl",
  "shift/shl_r32_cl",
  "shift/shl_r64_cl",
  "shift/shl_r_imm",
  "shift/shl_m_imm",
  "shift/shr_r8_cl",
  "shift/shr_r16_cl",
  "shift/shr_r32_cl",
  "shift/shr_r64_cl",
  "shift/shr_r_imm",
  "shift/shr_m_imm",
  "shift/sar_r8_cl",
  "shift/sar_r16_cl",
  "shift/sar_r32_cl",
  "shift/sar_r64_cl",
  "shift/sar_r_imm",
  "shift/sar_m_imm",
  "rotate/rol_r8_cl",
  "rotate/rol_r16_cl",
  "rotate/rol_r32_cl",
  "rotate/rol_r64_cl",
  "rotate/rol_r_imm",
  "rotate/rol_r_1",
  "rotate/rol_m_imm",
  "rotate/ror_r8_cl",
  "rotate/ror_r16_cl",
  "rotate/ror_r32_cl",
  "rotate/ror_r64_cl",
  "rotate/ror_r_imm",
  "rotate/ror_r_1",
  "rotate/ror_m_imm",
  "imul/2op_r16_r16",
  "imul/2op_r32_r32",
  "imul/2op_r64_r64",
  "imul/2op_r_m",
  "imul/3op_r16_r16_imm",
  "imul/3op_r32_r32_imm",
  "imul/3op_r64_r64_imm",
  "imul/3op_r_m_imm",
  "cmovcc/r16_r16",
  "cmovcc/r32_r32",
  "cmovcc/r64_r64",
  "cmovcc/r_m",
  "setcc/r8",
  "setcc/m8",
  "push/r64",
  "pop/r64",
  "jmp/rel",
  "jcc/rel",
  "jmp_indirect/r64",
  "jmp_indirect/m64",
  "call/rel",
  "ret",
];

/** Classifies any `exact`-tier decoded/lifted instruction into its canonical form ID in `EXACT_X64_FORM_IDS`. */
export function classifyExactFormId(insn: DecodedInsn, lifted: LiftedInsn): string | null {
  if (lifted.tier !== "exact") return null;
  const w = insn.opWidth;
  const sw = insn.srcWidth;
  const hasMem = insn.memAccess.length > 0;
  const hasDst = insn.dstReg !== null;
  const hasSrc = insn.srcReg !== null;

  if (insn.opClass === "nop" || insn.opClass === "pause" || insn.opClass === "cet_endbr") return insn.opClass;
  if (insn.opClass === "flags") return `flags/${insn.opName}`;
  if (insn.opClass === "ret") return "ret";
  if (insn.opClass === "jmp") return "jmp/rel";
  if (insn.opClass === "jcc") return "jcc/rel";
  if (insn.opClass === "call") return "call/rel";
  if (insn.opClass === "jmp_indirect") return hasMem ? "jmp_indirect/m64" : "jmp_indirect/r64";
  if (insn.opClass === "push") return "push/r64";
  if (insn.opClass === "pop") return "pop/r64";
  if (insn.opClass === "bswap") return `bswap/r${String(w)}`;
  if (insn.opClass === "cdq") return `cdq/${insn.opName}`;
  if (insn.opClass === "lea") return `lea/r${String(w)}_m`;
  if (insn.opClass === "setcc") return hasMem ? "setcc/m8" : "setcc/r8";
  if (insn.opClass === "cmovcc") return hasMem ? "cmovcc/r_m" : `cmovcc/r${String(w)}_r${String(w)}`;
  if (insn.opClass === "xchg") return hasMem ? "xchg/r64_m64" : `xchg/r${String(w)}_r${String(w)}`;
  if (insn.opClass === "movzx" || insn.opClass === "movsx") {
    return `${insn.opClass}/r_${hasMem ? "m" : "r"}${String(sw)}`;
  }
  if (insn.opClass === "mov") {
    if (hasDst && hasSrc && !hasMem) {
      if (w === 8 && (insn.dstSubReg === "high8" || insn.srcSubReg === "high8")) return "mov/h8_h8";
      return `mov/r${String(w)}_r${String(w)}`;
    }
    if (hasDst && !hasSrc && hasMem) return `mov/r${String(w)}_m${String(w)}`;
    if (!hasDst && hasSrc && hasMem) return `mov/m${String(w)}_r${String(w)}`;
    if (hasDst && !hasSrc && !hasMem) {
      if (w === 8 && insn.dstSubReg === "high8") return "mov/h8_imm";
      return `mov/r${String(w)}_imm`;
    }
    return `mov/m${String(w)}_imm`;
  }
  if (insn.opClass === "alu") {
    if (hasDst && hasSrc && !hasMem) return `alu/${insn.opName}_r${String(w)}_r${String(w)}`;
    if (hasDst && !hasSrc && !hasMem) return `alu/${insn.opName}_r_imm`;
    if (hasDst && hasMem) return `alu/${insn.opName}_r_m`;
    if (!hasDst && hasSrc && hasMem) return `alu/${insn.opName}_m_r`;
    return `alu/${insn.opName}_m_imm`;
  }
  if (insn.opClass === "cmp") {
    if (hasDst && hasSrc && !hasMem) return `cmp/r${String(w)}_r${String(w)}`;
    if (hasDst && !hasSrc && !hasMem) return "cmp/r_imm";
    if (hasDst && hasMem) return "cmp/r_m";
    if (!hasDst && hasSrc && hasMem) return "cmp/m_r";
    return "cmp/m_imm";
  }
  if (insn.opClass === "test") {
    if (hasDst && hasSrc && !hasMem) return `test/r${String(w)}_r${String(w)}`;
    if (hasDst && !hasSrc && !hasMem) return "test/r_imm";
    if (!hasDst && hasSrc && hasMem) return "test/m_r";
    return "test/m_imm";
  }
  if (insn.opClass === "incdec") {
    if (hasMem) return `incdec/${insn.opName}_m`;
    if (insn.opName === "inc" && w === 8 && insn.dstSubReg === "high8") return "incdec/inc_h8";
    return `incdec/${insn.opName}_r${String(w)}`;
  }
  if (insn.opClass === "unary") {
    if (hasMem) return `unary/${insn.opName}_m`;
    return `unary/${insn.opName}_r${String(w)}`;
  }
  if (insn.opClass === "shift" || insn.opClass === "rotate") {
    const opc = firstOpcodeByte(insn.bytesHex);
    const isCl = opc === 0xd2 || opc === 0xd3;
    const isOne = opc === 0xd0 || opc === 0xd1;
    if (hasMem) return `${insn.opClass}/${insn.opName}_m_imm`;
    if (isCl) return `${insn.opClass}/${insn.opName}_r${String(w)}_cl`;
    if (insn.opClass === "rotate" && isOne) return `rotate/${insn.opName}_r_1`;
    return `${insn.opClass}/${insn.opName}_r_imm`;
  }
  if (insn.opClass === "imul") {
    if (insn.immediate !== null) {
      return hasMem ? "imul/3op_r_m_imm" : `imul/3op_r${String(w)}_r${String(w)}_imm`;
    }
    return hasMem ? "imul/2op_r_m" : `imul/2op_r${String(w)}_r${String(w)}`;
  }
  return null;
}
