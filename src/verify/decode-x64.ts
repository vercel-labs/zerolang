/**
 * A fail-closed decoder for x86_64 instructions the leaf profiles are written in.
 *
 * It reports instruction boundaries, lengths, opcode classes, register reads and
 * writes, branch targets, and memory access shapes. Anything it does not recognize and
 * any encoding it cannot fully account for is a failure. It is never a guess and never
 * a partial decode.
 *
 * It reads bytes, and it does not decide what a leaf may contain. `isa-profile.ts`
 * holds the allowlist policy, applied by the verifier to the instructions this module
 * returns, so a form added here is decoded and compared before any profile accepts it.
 *
 * Decoding is serialization, not assembly: bytes go in, facts come out.
 */
import { readIntLE, readUIntLE, sliceHex } from "./bytes.ts";
import {
  CALLER_SAVED,
  CALLEE_SAVED,
  REFUSED_OPCODES,
  REG64,
  normalizeReg,
  regName,
  widthOfReg,
  xmmName,
  type OperandWidth,
  type RegisterWidth,
} from "./isa-profile.ts";

export type MemAccess = {
  kind: "read" | "write" | "readwrite";
  base: string | null;
  index: string | null;
  scale: number;
  disp: number;
  width: number;
  ripRelative: boolean;
};

export type BranchKind = "jmp" | "jcc" | "ret" | "call";

export type SubRegKind = "full64" | "low32" | "low16" | "low8" | "high8";

export type FlagEffect = "none" | "cmp" | "test" | "zero_only" | "clobber";

export type DecodedInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  opClass: string;
  opName: string;
  opWidth: OperandWidth;
  srcWidth: OperandWidth;
  dstSubReg: SubRegKind | null;
  srcSubReg: SubRegKind | null;
  flagEffect: FlagEffect;
  immediateU32: number | null;
  condition: string | null;
  dstReg: string | null;
  srcReg: string | null;
  readsRegs: string[];
  writesRegs: string[];
  branchTarget: number | null;
  branchKind: BranchKind | null;
  memAccess: MemAccess[];
  immediate: number | null;
  stackDelta: number;
  terminates: boolean;
  conditional: boolean;
};

export type DecodeFailure = {
  ok: false;
  code: string;
  offset: number;
  bytesHex: string;
  message: string;
};

export type DecodeSuccess = { ok: true; insns: DecodedInsn[] };

export type DecodeResult = DecodeSuccess | DecodeFailure;

type Cursor = { bytes: readonly number[]; pos: number };

type PrefixState = {
  rexPresent: boolean;
  rexW: boolean;
  rexR: boolean;
  rexX: boolean;
  rexB: boolean;
  op16: boolean;
  f3: boolean;
};

type Operand = {
  mod: number;
  reg: number;
  rm: number;
  mem: MemAccess | null;
};

export const CONDITIONS: readonly string[] = [
  "o", "no", "b", "ae", "e", "ne", "be", "a",
  "s", "ns", "p", "np", "l", "ge", "le", "g",
];

/** How a write of `width` bits to `name` changes the 64-bit register. */
export function subRegOf(name: string | null, width: OperandWidth): SubRegKind | null {
  if (name === null || width === 128) {
    return null;
  }
  if (width === 64) return "full64";
  if (width === 32) return "low32";
  if (width === 16) return "low16";
  if (name === "ah" || name === "ch" || name === "dh" || name === "bh") return "high8";
  return "low8";
}

function failure(code: string, offset: number, bytes: readonly number[], message: string): DecodeFailure {
  return { ok: false, code, offset, bytesHex: sliceHex(bytes, offset, offset + 8), message };
}

function need(cur: Cursor, count: number): boolean {
  return cur.pos + count <= cur.bytes.length;
}

function readableInsn(
  offset: number,
  cur: Cursor,
  opClass: string,
  extras: Partial<DecodedInsn>,
): DecodedInsn {
  const length = cur.pos - offset;
  const insn: DecodedInsn = {
    offset,
    length,
    bytesHex: sliceHex(cur.bytes, offset, offset + length),
    opClass,
    opName: opClass,
    opWidth: 64,
    srcWidth: 64,
    dstSubReg: null,
    srcSubReg: null,
    flagEffect: "none",
    immediateU32: null,
    condition: null,
    dstReg: null,
    srcReg: null,
    readsRegs: [],
    writesRegs: [],
    branchTarget: null,
    branchKind: null,
    memAccess: [],
    immediate: null,
    stackDelta: 0,
    terminates: false,
    conditional: false,
  };
  if (extras.opName !== undefined) insn.opName = extras.opName;
  if (extras.opWidth !== undefined) insn.opWidth = extras.opWidth;
  if (extras.srcWidth !== undefined) insn.srcWidth = extras.srcWidth;
  if (extras.flagEffect !== undefined) insn.flagEffect = extras.flagEffect;
  if (extras.immediateU32 !== undefined) insn.immediateU32 = extras.immediateU32;
  if (extras.dstSubReg !== undefined) insn.dstSubReg = extras.dstSubReg;
  if (extras.srcSubReg !== undefined) insn.srcSubReg = extras.srcSubReg;
  if (extras.condition !== undefined) insn.condition = extras.condition;

  if (extras.dstReg !== undefined) insn.dstReg = extras.dstReg;
  if (extras.srcReg !== undefined) insn.srcReg = extras.srcReg;
  if (extras.readsRegs !== undefined) insn.readsRegs = extras.readsRegs;
  if (extras.writesRegs !== undefined) insn.writesRegs = extras.writesRegs;
  // Every write is canonicalized to its 64-bit register before any prohibition or
  // liveness check sees it. A narrow write to esp or sp is still a write to rsp, and a
  // write to ah is still a write to rax, whatever register name the decoder derived.
  const canonicalWrites: string[] = [];
  for (const written of insn.writesRegs) {
    const canonical = normalizeReg(written);
    if (canonicalWrites.indexOf(canonical) < 0) {
      canonicalWrites.push(canonical);
    }
  }
  insn.writesRegs = canonicalWrites;
  if (extras.branchTarget !== undefined) insn.branchTarget = extras.branchTarget;
  if (extras.branchKind !== undefined) insn.branchKind = extras.branchKind;
  if (extras.memAccess !== undefined) insn.memAccess = extras.memAccess;
  if (extras.immediate !== undefined) insn.immediate = extras.immediate;
  if (extras.stackDelta !== undefined) insn.stackDelta = extras.stackDelta;
  if (extras.terminates !== undefined) insn.terminates = extras.terminates;
  if (extras.conditional !== undefined) insn.conditional = extras.conditional;

  // Derive widths and sub-register kinds only now that every operand is copied, so a
  // partial write is never mistaken for a full-width one.
  if (extras.opWidth === undefined) {
    if (insn.dstReg !== null) {
      insn.opWidth = widthOfReg(insn.dstReg);
    } else if (insn.memAccess.length > 0) {
      insn.opWidth = (insn.memAccess[0] as MemAccess).width * 8 as OperandWidth;
    }
  }
  if (extras.srcWidth === undefined) {
    if (insn.srcReg !== null) {
      insn.srcWidth = widthOfReg(insn.srcReg);
    } else if (insn.memAccess.length > 0) {
      insn.srcWidth = (insn.memAccess[0] as MemAccess).width * 8 as OperandWidth;
    }
  }
  insn.dstSubReg = subRegOf(insn.dstReg, insn.opWidth);
  insn.srcSubReg = subRegOf(insn.srcReg, insn.srcWidth);

  if (extras.flagEffect === undefined) {
    insn.flagEffect = defaultFlagEffect(insn.opName);
  }
  return insn;
}

/** What an instruction does to the arithmetic flags, by name. */
function defaultFlagEffect(opName: string): FlagEffect {
  if (opName === "cmp") return "cmp";
  if (opName === "test") return "test";
  if (opName === "add" || opName === "sub") return "clobber";
  if (opName === "and" || opName === "or" || opName === "xor") return "zero_only";
  if (opName === "inc" || opName === "dec") return "zero_only";
  if (
    opName === "not" ||
    opName === "neg" ||
    opName === "shl" ||
    opName === "shr" ||
    opName === "sar" ||
    opName === "imul" ||
    opName === "mul" ||
    opName === "div" ||
    opName === "idiv"
  ) {
    return "clobber";
  }
  return "none";
}

function regAt(last: DecodedInsn, index: number, width: RegisterWidth, rex: boolean): string {
  return regName(index, width, rex);
}

function operandWidth(pfx: PrefixState): RegisterWidth {
  if (pfx.rexW) return 64;
  if (pfx.op16) return 16;
  return 32;
}

function widthBytes(width: RegisterWidth): number {
  if (width === 8) return 1;
  if (width === 16) return 2;
  if (width === 32) return 4;
  return 8;
}

function refuse(cur: Cursor, offset: number, opcodeHex: string): DecodeFailure {
  for (const entry of REFUSED_OPCODES) {
    if (entry.bytesHex === opcodeHex) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${entry.name}: ${entry.reason}`);
    }
  }
  return failure(
    "opcode-not-allowed",
    offset,
    cur.bytes,
    `opcode ${opcodeHex} is outside the v1 leaf allowlist`,
  );
}

type ModRMResult = { ok: true; op: Operand } | DecodeFailure;

function readModRM(
  cur: Cursor,
  pfx: PrefixState,
  width: number,
  kind: MemAccess["kind"],
): ModRMResult {
  if (!need(cur, 1)) {
    return failure("undecodable", cur.pos, cur.bytes, "truncated ModRM byte");
  }
  const byte = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  const mod = byte >> 6;
  const reg = ((byte >> 3) & 7) + (pfx.rexR ? 8 : 0);
  const rmLow = byte & 7;
  const rm = rmLow + (pfx.rexB ? 8 : 0);

  if (mod === 3) {
    return { ok: true, op: { mod, reg, rm, mem: null } };
  }

  let base: string | null = null;
  let index: string | null = null;
  let scale = 1;
  let disp = 0;
  let ripRelative = false;

  if (rmLow === 4) {
    if (!need(cur, 1)) {
      return failure("undecodable", cur.pos, cur.bytes, "truncated SIB byte");
    }
    const sib = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    scale = 1 << (sib >> 6);
    const indexLow = (sib >> 3) & 7;
    const baseLow = sib & 7;
    if (!(indexLow === 4 && !pfx.rexX)) {
      index = REG64[indexLow + (pfx.rexX ? 8 : 0)] as string;
    }
    if (baseLow === 5 && mod === 0) {
      if (!need(cur, 4)) {
        return failure("undecodable", cur.pos, cur.bytes, "truncated disp32 in SIB");
      }
      disp = readIntLE(cur.bytes, cur.pos, 4);
      cur.pos += 4;
    } else {
      base = REG64[baseLow + (pfx.rexB ? 8 : 0)] as string;
    }
  } else if (mod === 0 && rmLow === 5) {
    ripRelative = true;
    if (!need(cur, 4)) {
      return failure("undecodable", cur.pos, cur.bytes, "truncated rip-relative disp32");
    }
    disp = readIntLE(cur.bytes, cur.pos, 4);
    cur.pos += 4;
  } else {
    base = REG64[rmLow + (pfx.rexB ? 8 : 0)] as string;
  }

  if (mod === 1) {
    if (!need(cur, 1)) {
      return failure("undecodable", cur.pos, cur.bytes, "truncated disp8");
    }
    disp = readIntLE(cur.bytes, cur.pos, 1);
    cur.pos += 1;
  } else if (mod === 2) {
    if (!need(cur, 4)) {
      return failure("undecodable", cur.pos, cur.bytes, "truncated disp32");
    }
    disp = readIntLE(cur.bytes, cur.pos, 4);
    cur.pos += 4;
  }

  const mem: MemAccess = {
    kind,
    base,
    index,
    scale,
    disp,
    width,
    ripRelative,
  };
  return { ok: true, op: { mod, reg, rm, mem } };
}

function readImm(cur: Cursor, bytesCount: number, signed: boolean): number | DecodeFailure {
  if (!need(cur, bytesCount)) {
    return failure("undecodable", cur.pos, cur.bytes, `truncated ${bytesCount}-byte immediate`);
  }
  const value = signed ? readIntLE(cur.bytes, cur.pos, bytesCount) : readUIntLE(cur.bytes, cur.pos, bytesCount);
  cur.pos += bytesCount;
  return value;
}

function memRegs(mem: MemAccess | null): string[] {
  const out: string[] = [];
  if (mem === null) {
    return out;
  }
  if (mem.base !== null) out.push(mem.base);
  if (mem.index !== null) out.push(mem.index);
  return out;
}

function rmReadWidth(width: RegisterWidth, byteOp: boolean): RegisterWidth {
  return byteOp ? 8 : width;
}

function decodeAlu(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op: number,
  name: string,
): DecodedInsn | DecodeFailure {
  const form = op & 7;
  const width = operandWidth(pfx);

  if (form === 4 || form === 5) {
    const accName = regName(0, form === 4 ? 8 : width, pfx.rexPresent);
    const immWidth = form === 4 ? 1 : width === 16 ? 2 : 4;
    const imm = readImm(cur, immWidth, true);
    if (typeof imm !== "number") return imm;
    const writes = name === "cmp" ? [] : [normalizeReg(accName)];
    return readableInsn(offset, cur, name === "cmp" ? "cmp" : "alu", {
      opName: name,
      dstReg: accName,
      srcReg: null,
      readsRegs: [normalizeReg(accName)],
      writesRegs: writes,
      immediate: imm,
      immediateU32: imm >= 0 && imm <= 0xffffffff ? imm : null,
    });
  }

  const byteOp = form === 0 || form === 2;
  const rmWidth = rmReadWidth(width, byteOp);
  const isDest = (form === 0 || form === 1) && name !== "cmp";
  const op0r = readModRM(cur, pfx, widthBytes(rmWidth), isDest ? "readwrite" : "read");
  if (op0r.ok === false) return op0r;
    const op0 = op0r.op;

  const regIndex = op0.reg;
  const rmIsDest = form === 0 || form === 1;
  const regOperand = regName(regIndex, rmWidth, pfx.rexPresent);
  const rmOperand =
    op0.mod === 3 ? regName(op0.rm, rmWidth, pfx.rexPresent) : null;

  const reads: string[] = [normalizeReg(regOperand)];
  const writes: string[] = [];
  if (rmOperand !== null) reads.push(normalizeReg(rmOperand));
  for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));

  if (name !== "cmp") {
    if (rmIsDest && rmOperand !== null) {
      writes.push(normalizeReg(rmOperand));
    } else if (rmIsDest) {
      // memory destination: no register write
    } else {
      writes.push(normalizeReg(regOperand));
    }
  }

  return readableInsn(offset, cur, name === "cmp" ? "cmp" : "alu", {
    opName: name,
    dstReg: rmIsDest ? rmOperand : regOperand,
    srcReg: rmIsDest ? regOperand : rmOperand,
    readsRegs: reads,
    writesRegs: writes,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeSseXmmRm(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  opClass: string,
  opName: string,
  memBytes: number,
  rmIsDst: boolean,
  readsDst: boolean,
  writesDst: boolean,
  hasImm8: boolean,
  flagEffect: FlagEffect,
): DecodedInsn | DecodeFailure {
  const memKind: MemAccess["kind"] = rmIsDst ? "write" : "read";
  const op0r = readModRM(cur, pfx, memBytes, memKind);
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  let imm: number | null = null;
  if (hasImm8) {
    const immVal = readImm(cur, 1, false);
    if (typeof immVal !== "number") return immVal;
    imm = immVal;
  }
  const regXmm = xmmName(op0.reg);
  const rmXmm = op0.mod === 3 ? xmmName(op0.rm) : null;
  const dstReg = rmIsDst ? rmXmm : regXmm;
  const srcReg = rmIsDst ? regXmm : rmXmm;
  const reads: string[] = [];
  const writes: string[] = [];
  if (rmIsDst) {
    if (readsDst && rmXmm !== null) reads.push(rmXmm);
    reads.push(regXmm);
    if (rmXmm !== null && writesDst) writes.push(rmXmm);
  } else {
    if (readsDst) reads.push(regXmm);
    if (rmXmm !== null) reads.push(rmXmm);
    if (writesDst) writes.push(regXmm);
  }
  for (const r of memRegs(op0.mem)) {
    const canon = normalizeReg(r);
    if (reads.indexOf(canon) < 0) reads.push(canon);
  }
  return readableInsn(offset, cur, opClass, {
    opName,
    dstReg,
    srcReg,
    opWidth: dstReg !== null ? 128 : (memBytes * 8) as OperandWidth,
    srcWidth: srcReg !== null ? 128 : (memBytes * 8) as OperandWidth,
    readsRegs: reads,
    writesRegs: writes,
    immediate: imm,
    immediateU32: imm,
    flagEffect,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeSseXmmGpr(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  opClass: string,
  opName: string,
  gprWidth: RegisterWidth,
  gprIsDst: boolean,
  memBytes: number,
  readsDst: boolean,
  requireRegRm: boolean,
): DecodedInsn | DecodeFailure {
  const memKind: MemAccess["kind"] = gprIsDst && opClass === "sse_mov" && !requireRegRm ? "write" : "read";
  const op0r = readModRM(cur, pfx, memBytes, memKind);
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  if (requireRegRm && op0.mod !== 3) {
    return failure("opcode-not-allowed", offset, cur.bytes, `${opName} requires a register source operand`);
  }
  // When gprIsDst is true and opName is movd/movq (66 0F 7E), ModRM r/m is the GPR/mem destination
  // and ModRM /reg is the XMM source. For cvttss2si/cvtss2si/movmskps, ModRM /reg is the GPR
  // destination and ModRM r/m is the XMM/mem source.
  const rmIsGprDst = gprIsDst && (opName === "movd" || opName === "movq");
  let dstReg: string | null = null;
  let srcReg: string | null = null;
  let opWidth: OperandWidth = 128;
  let srcWidth: OperandWidth = 128;
  const reads: string[] = [];
  const writes: string[] = [];

  if (rmIsGprDst) {
    const srcXmm = xmmName(op0.reg);
    const dstGpr = op0.mod === 3 ? regName(op0.rm, gprWidth, pfx.rexPresent) : null;
    dstReg = dstGpr;
    srcReg = srcXmm;
    opWidth = dstGpr !== null ? gprWidth : ((memBytes * 8) as OperandWidth);
    srcWidth = 128;
    reads.push(srcXmm);
    if (dstGpr !== null) writes.push(normalizeReg(dstGpr));
  } else if (gprIsDst) {
    const dstGpr = regName(op0.reg, gprWidth, pfx.rexPresent);
    const srcXmm = op0.mod === 3 ? xmmName(op0.rm) : null;
    dstReg = dstGpr;
    srcReg = srcXmm;
    opWidth = gprWidth;
    srcWidth = srcXmm !== null ? 128 : ((memBytes * 8) as OperandWidth);
    if (srcXmm !== null) reads.push(srcXmm);
    writes.push(normalizeReg(dstGpr));
  } else {
    const dstXmm = xmmName(op0.reg);
    const srcGpr = op0.mod === 3 ? regName(op0.rm, gprWidth, pfx.rexPresent) : null;
    dstReg = dstXmm;
    srcReg = srcGpr;
    opWidth = 128;
    srcWidth = srcGpr !== null ? gprWidth : ((memBytes * 8) as OperandWidth);
    if (readsDst) reads.push(dstXmm);
    if (srcGpr !== null) reads.push(normalizeReg(srcGpr));
    writes.push(dstXmm);
  }

  for (const r of memRegs(op0.mem)) {
    const canon = normalizeReg(r);
    if (reads.indexOf(canon) < 0) reads.push(canon);
  }
  return readableInsn(offset, cur, opClass, {
    opName,
    dstReg,
    srcReg,
    opWidth,
    srcWidth,
    readsRegs: reads,
    writesRegs: writes,
    flagEffect: "none",
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeSseTwoByte(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op2: number,
): DecodedInsn | DecodeFailure | null {
  // F3 0F: scalar single-precision (ss) and movdqu / movq
  if (pfx.f3) {
    if (op2 === 0x10) {
      // movss xmm, xmm preserves the upper 96 bits of dst, while movss xmm, m32 zeros them.
      const isReg = need(cur, 1) && ((cur.bytes[cur.pos] as number) >> 6) === 3;
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movss", 4, false, isReg, true, false, "none");
    }
    if (op2 === 0x11) {
      // movss xmm, xmm preserves the upper 96 bits of dst (ModRM r/m), while movss m32, xmm stores 4 bytes.
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movss", 4, true, true, true, false, "none");
    }
    if (op2 === 0x2a) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_cvt", "cvtsi2ss", gw, false, widthBytes(gw), true, false);
    }
    if (op2 === 0x2c || op2 === 0x2d) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_cvt", op2 === 0x2c ? "cvttss2si" : "cvtss2si", gw, true, 4, false, false);
    }
    if (op2 === 0x51) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "sqrtss", 4, false, true, true, false, "none");
    if (op2 === 0x52) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "rsqrtss", 4, false, true, true, false, "none");
    if (op2 === 0x53) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "rcpss", 4, false, true, true, false, "none");
    if (op2 === 0x58) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "addss", 4, false, true, true, false, "none");
    if (op2 === 0x59) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "mulss", 4, false, true, true, false, "none");
    if (op2 === 0x5b) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvttps2dq", 16, false, false, true, false, "none");
    if (op2 === 0x5c) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "subss", 4, false, true, true, false, "none");
    if (op2 === 0x5d) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "minss", 4, false, true, true, false, "none");
    if (op2 === 0x5e) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "divss", 4, false, true, true, false, "none");
    if (op2 === 0x5f) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "maxss", 4, false, true, true, false, "none");
    if (op2 === 0x6f) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movdqu", 16, false, false, true, false, "none");
    if (op2 === 0x7e) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movq", 8, false, false, true, false, "none");
    if (op2 === 0x7f) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movdqu", 16, true, false, true, false, "none");
    if (op2 === 0xc2) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "cmpss", 4, false, true, true, true, "none");
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `two-byte opcode f3 0f ${op2.toString(16)} is outside the v1 leaf allowlist`,
    );
  }

  // 66 0F: SSE2 integer XMM operations, movd/movq, cvtps2dq
  if (pfx.op16) {
    if (op2 === 0x5b) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtps2dq", 16, false, false, true, false, "none");
    if (op2 === 0x67) return decodeSseXmmRm(cur, offset, pfx, "sse_pack", "packuswb", 16, false, true, true, false, "none");
    if (op2 === 0x6b) return decodeSseXmmRm(cur, offset, pfx, "sse_pack", "packssdw", 16, false, true, true, false, "none");
    if (op2 === 0x6e) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_mov", pfx.rexW ? "movq" : "movd", gw, false, widthBytes(gw), false, false);
    }
    if (op2 === 0x6f) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movdqa", 16, false, false, true, false, "none");
    if (op2 === 0x70) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "pshufd", 16, false, false, true, true, "none");
    if (op2 === 0x7e) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_mov", pfx.rexW ? "movq" : "movd", gw, true, widthBytes(gw), false, false);
    }
    if (op2 === 0x7f) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movdqa", 16, true, false, true, false, "none");
    if (op2 === 0xd6) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movq", 8, true, false, true, false, "none");
    if (op2 === 0xdb) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "pand", 16, false, true, true, false, "none");
    if (op2 === 0xeb) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "por", 16, false, true, true, false, "none");
    if (op2 === 0xef) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "pxor", 16, false, true, true, false, "none");
    if (op2 === 0xfa) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubd", 16, false, true, true, false, "none");
    if (op2 === 0xfe) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "paddd", 16, false, true, true, false, "none");
    return null;
  }

  // Unprefixed 0F: packed single-precision (ps) and comiss/ucomiss/movmskps
  if (op2 === 0x10) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movups", 16, false, false, true, false, "none");
  if (op2 === 0x11) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movups", 16, true, false, true, false, "none");
  if (op2 === 0x12 || op2 === 0x16) {
    const modrmByte = need(cur, 1) ? (cur.bytes[cur.pos] as number) : 0;
    const isReg = (modrmByte >> 6) === 3;
    const name = op2 === 0x12 ? (isReg ? "movhlps" : "movlps") : (isReg ? "movlhps" : "movhps");
    return decodeSseXmmRm(cur, offset, pfx, "sse_mov", name, 8, false, true, true, false, "none");
  }
  if (op2 === 0x13 || op2 === 0x17) {
    if (!need(cur, 1)) return failure("undecodable", cur.pos, cur.bytes, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${op2 === 0x13 ? "movlps" : "movhps"} store requires a memory destination`);
    }
    return decodeSseXmmRm(cur, offset, pfx, "sse_mov", op2 === 0x13 ? "movlps" : "movhps", 8, true, false, true, false, "none");
  }
  if (op2 === 0x14) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "unpcklps", 16, false, true, true, false, "none");
  if (op2 === 0x15) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "unpckhps", 16, false, true, true, false, "none");
  if (op2 === 0x28) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movaps", 16, false, false, true, false, "none");
  if (op2 === 0x29) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movaps", 16, true, false, true, false, "none");
  if (op2 === 0x2e) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "ucomiss", 4, false, true, false, false, "clobber");
  if (op2 === 0x2f) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "comiss", 4, false, true, false, false, "clobber");
  if (op2 === 0x50) return decodeSseXmmGpr(cur, offset, pfx, "sse_mov", "movmskps", 32, true, 16, false, true);
  if (op2 === 0x51) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "sqrtps", 16, false, false, true, false, "none");
  if (op2 === 0x52) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "rsqrtps", 16, false, false, true, false, "none");
  if (op2 === 0x53) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "rcpps", 16, false, false, true, false, "none");
  if (op2 === 0x54) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "andps", 16, false, true, true, false, "none");
  if (op2 === 0x55) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "andnps", 16, false, true, true, false, "none");
  if (op2 === 0x56) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "orps", 16, false, true, true, false, "none");
  if (op2 === 0x57) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "xorps", 16, false, true, true, false, "none");
  if (op2 === 0x58) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "addps", 16, false, true, true, false, "none");
  if (op2 === 0x59) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "mulps", 16, false, true, true, false, "none");
  if (op2 === 0x5b) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtdq2ps", 16, false, false, true, false, "none");
  if (op2 === 0x5c) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "subps", 16, false, true, true, false, "none");
  if (op2 === 0x5d) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "minps", 16, false, true, true, false, "none");
  if (op2 === 0x5e) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "divps", 16, false, true, true, false, "none");
  if (op2 === 0x5f) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "maxps", 16, false, true, true, false, "none");
  if (op2 === 0xc2) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "cmpps", 16, false, true, true, true, "none");
  if (op2 === 0xc6) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "shufps", 16, false, true, true, true, "none");
  return null;
}

function decodeTwoByte(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
): DecodedInsn | DecodeFailure {
  if (!need(cur, 1)) {
    return failure("undecodable", offset, cur.bytes, "truncated two-byte opcode");
  }
  const op2 = cur.bytes[cur.pos] as number;
  cur.pos += 1;

  const sse = decodeSseTwoByte(cur, offset, pfx, op2);
  if (sse !== null) {
    return sse;
  }
  if (pfx.op16 && pfx.rexW) {
    return failure("opcode-not-allowed", offset, cur.bytes, "a 66 prefix combined with REX.W is redundant");
  }
  const width = operandWidth(pfx);

  if (op2 === 0x05) {
    // syscall renumbers rax, and it overwrites rcx and r11 with the return address and
    // the saved flags. The frozen profile refuses it; the decoder still reads it.
    return readableInsn(offset, cur, "syscall", {
      opWidth: 64,
      readsRegs: ["rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"],
      writesRegs: ["rax", "rcx", "r11"],
      flagEffect: "clobber",
    });
  }
  if (op2 === 0x0b) return refuse(cur, offset, "0f 0b");
  if (op2 === 0x31) return refuse(cur, offset, "0f 31");
  if (op2 === 0x34) return refuse(cur, offset, "0f 34");

  if (op2 >= 0x80 && op2 <= 0x8f) {
    if (!need(cur, 4)) {
      return failure("undecodable", cur.pos, cur.bytes, "truncated rel32");
    }
    const rel = readIntLE(cur.bytes, cur.pos, 4);
    cur.pos += 4;
    const target = cur.pos + rel;
    return readableInsn(offset, cur, "jcc", {
      condition: CONDITIONS[op2 & 0xf] as string,
      branchTarget: target,
      branchKind: "jcc",
      conditional: true,
    });
  }

  if (op2 >= 0x90 && op2 <= 0x9f) {
    const op0r = readModRM(cur, pfx, 1, "write");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const writes =
      op0.mod === 3 ? [normalizeReg(regName(op0.rm, 8, pfx.rexPresent))] : [];
    return readableInsn(offset, cur, "setcc", {
      dstReg: op0.mod === 3 ? regName(op0.rm, 8, pfx.rexPresent) : null,
      writesRegs: writes,
      readsRegs: memRegs(op0.mem).map(normalizeReg),
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op2 >= 0x40 && op2 <= 0x4f) {
    const op0r = readModRM(cur, pfx, widthBytes(width), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dest = regName(op0.reg, width, pfx.rexPresent);
    const src = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
    const reads: string[] = [normalizeReg(dest)];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, "cmovcc", {
      dstReg: dest,
      srcReg: src,
      readsRegs: reads,
      writesRegs: [normalizeReg(dest)],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op2 === 0xb6 || op2 === 0xb7 || op2 === 0xbe || op2 === 0xbf) {
    const srcWidth: RegisterWidth = op2 === 0xb6 || op2 === 0xbe ? 8 : 16;
    const op0r = readModRM(cur, pfx, widthBytes(srcWidth), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dest = regName(op0.reg, width, pfx.rexPresent);
    const src = op0.mod === 3 ? regName(op0.rm, srcWidth, pfx.rexPresent) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, op2 === 0xb6 || op2 === 0xb7 ? "movzx" : "movsx", {
      dstReg: dest,
      srcReg: src,
      opWidth: width,
      srcWidth: srcWidth,
      readsRegs: reads,
      writesRegs: [normalizeReg(dest)],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op2 === 0xaf) {
    const op0r = readModRM(cur, pfx, widthBytes(width), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dest = regName(op0.reg, width, pfx.rexPresent);
    const src = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
    const reads: string[] = [normalizeReg(dest)];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, "imul", {
      dstReg: dest,
      srcReg: src,
      readsRegs: reads,
      writesRegs: [normalizeReg(dest)],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  return failure(
    "opcode-not-allowed",
    offset,
    cur.bytes,
    `two-byte opcode 0f ${op2.toString(16)} is outside the v1 leaf allowlist`,
  );
}

function decodeShift(cur: Cursor, offset: number, pfx: PrefixState, op: number): DecodedInsn | DecodeFailure {
  const byteOp = op === 0xc0 || op === 0xd0 || op === 0xd2;
  const width: RegisterWidth = byteOp ? 8 : operandWidth(pfx);
  const op0r = readModRM(cur, pfx, widthBytes(width), "readwrite");
  if (op0r.ok === false) return op0r;
    const op0 = op0r.op;

  const group = op0.reg & 7;
  if (group !== 4 && group !== 5 && group !== 7) {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `shift group /${group} is not part of the v1 leaf allowlist (only shl, shr, sar)`,
    );
  }

  let count = 1;
  if (op === 0xc0 || op === 0xc1) {
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    count = imm;
  } else if (op === 0xd2 || op === 0xd3) {
    count = -1;
  }

  const dest = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
  const reads = memRegs(op0.mem).map(normalizeReg);
  const writes: string[] = [];
  if (dest !== null) {
    reads.push(normalizeReg(dest));
    writes.push(normalizeReg(dest));
  }
  if (count === -1) reads.push("rcx");

  return readableInsn(offset, cur, "shift", {
    opName: group === 4 ? "shl" : group === 5 ? "shr" : "sar",
    dstReg: dest,
    readsRegs: reads,
    writesRegs: writes,
    immediate: count === -1 ? null : count,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeGroup1(cur: Cursor, offset: number, pfx: PrefixState, op: number): DecodedInsn | DecodeFailure {
  const byteOp = op === 0x80;
  const width: RegisterWidth = byteOp ? 8 : operandWidth(pfx);
  const op0r = readModRM(cur, pfx, widthBytes(width), "readwrite");
  if (op0r.ok === false) return op0r;
    const op0 = op0r.op;

  const group = op0.reg & 7;
  let name = "";
  if (group === 0) name = "add";
  else if (group === 1) name = "or";
  else if (group === 4) name = "and";
  else if (group === 5) name = "sub";
  else if (group === 6) name = "xor";
  else if (group === 7) name = "cmp";
  else {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `group-1 /${group} (adc or sbb) is not part of the v1 leaf allowlist`,
    );
  }
  if (name === "cmp" && op0.mem !== null) {
    op0.mem.kind = "read";
  }

  const immWidth = op === 0x80 || op === 0x83 ? 1 : width === 16 ? 2 : 4;
  const imm = readImm(cur, immWidth, true);
  if (typeof imm !== "number") return imm;

  const dest = op0.mod === 3 ? normalizeReg(regName(op0.rm, width, pfx.rexPresent)) : null;
  const reads = memRegs(op0.mem).map(normalizeReg);
  const writes: string[] = [];
  if (dest !== null) {
    reads.push(dest);
    if (name !== "cmp") writes.push(dest);
  }
  return readableInsn(offset, cur, name === "cmp" ? "cmp" : "alu", {
    opName: name,
    dstReg: op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null,
    srcReg: null,
    readsRegs: reads,
    writesRegs: writes,
    immediate: imm,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeGroup3(cur: Cursor, offset: number, pfx: PrefixState, op: number): DecodedInsn | DecodeFailure {
  const byteOp = op === 0xf6;
  const width: RegisterWidth = byteOp ? 8 : operandWidth(pfx);
  const op0r = readModRM(cur, pfx, widthBytes(width), "readwrite");
  if (op0r.ok === false) return op0r;
    const op0 = op0r.op;

  const group = op0.reg & 7;
  if (group === 0 || group === 1) {
    // test reads its destination; it never writes it.
    if (op0.mem !== null) {
      op0.mem.kind = "read";
    }
    const immWidth = byteOp ? 1 : width === 16 ? 2 : 4;
    const imm = readImm(cur, immWidth, true);
    if (typeof imm !== "number") return imm;
    const dest = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
    const reads = memRegs(op0.mem).map(normalizeReg);
    if (dest !== null) reads.push(normalizeReg(dest));
    return readableInsn(offset, cur, "test", {
      dstReg: dest,
      readsRegs: reads,
      immediate: imm,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }
  if (group === 2 || group === 3) {
    const dest = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
    const reads = memRegs(op0.mem).map(normalizeReg);
    const writes: string[] = [];
    if (dest !== null) {
      reads.push(normalizeReg(dest));
      writes.push(normalizeReg(dest));
    }
    return readableInsn(offset, cur, "unary", {
      opName: group === 2 ? "not" : "neg",
      dstReg: dest,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }
  if (group === 4 || group === 5 || group === 6 || group === 7) {
    // The one-operand multiply and divide forms: the ModRM operand is the source, and
    // rax with rdx carry the result. The frozen profile refuses them by class.
    if (op0.mem !== null) {
      op0.mem.kind = "read";
    }
    const source = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
    const reads: string[] = [];
    if (source !== null) reads.push(normalizeReg(source));
    for (const r of memRegs(op0.mem)) {
      reads.push(normalizeReg(r));
    }
    // The byte forms work in ax: mul and imul leave the product there, and div and idiv
    // split it into al and ah. Only the wider forms reach rdx, as the high half of the
    // dividend or the high half of the product.
    const byteOp = width === 8;
    reads.push("rax");
    if (!byteOp && (group === 6 || group === 7)) {
      reads.push("rdx");
    }
    const opName = group === 4 ? "mul" : group === 5 ? "imul" : group === 6 ? "div" : "idiv";
    return readableInsn(offset, cur, opName, {
      opName,
      dstReg: null,
      srcReg: source,
      opWidth: width,
      srcWidth: width,
      readsRegs: reads,
      writesRegs: byteOp ? ["rax"] : ["rax", "rdx"],
      flagEffect: "clobber",
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }
  return failure(
    "opcode-not-allowed",
    offset,
    cur.bytes,
    `group-3 /${group} is not a form this decoder knows`,
  );
}

function decodeOne(bytes: readonly number[], offset: number): DecodedInsn | DecodeFailure {
  const cur: Cursor = { bytes, pos: offset };
  const pfx: PrefixState = {
    rexPresent: false,
    rexW: false,
    rexR: false,
    rexX: false,
    rexB: false,
    op16: false,
    f3: false,
  };

  // Prefixes.
  while (true) {
    if (!need(cur, 1)) {
      return failure("undecodable", offset, bytes, "truncated instruction");
    }
    const byte = bytes[cur.pos] as number;
    if (byte === 0x66) {
      if (pfx.op16 || pfx.f3) {
        return failure("opcode-not-allowed", offset, bytes, "redundant operand-size prefix");
      }
      if (pfx.rexPresent) {
        return failure("opcode-not-allowed", offset, bytes, "a 66 prefix after REX is not a valid encoding");
      }
      pfx.op16 = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0xf3) {
      if (pfx.f3 || pfx.op16 || pfx.rexPresent) {
        return refuse(cur, offset, "f3");
      }
      pfx.f3 = true;
      cur.pos += 1;
      continue;
    }
    if (byte >= 0x40 && byte <= 0x4f) {
      if (pfx.rexPresent) {
        return failure("opcode-not-allowed", offset, bytes, "redundant REX prefix");
      }
      pfx.rexPresent = true;
      pfx.rexW = (byte & 8) !== 0;
      pfx.rexR = (byte & 4) !== 0;
      pfx.rexX = (byte & 2) !== 0;
      pfx.rexB = (byte & 1) !== 0;
      cur.pos += 1;
      continue;
    }
    if (byte === 0x67) return refuse(cur, offset, "67");
    if (byte === 0xf0) return refuse(cur, offset, "f0");
    if (byte === 0xf2) return refuse(cur, offset, "f2");
    if (byte === 0x26 || byte === 0x2e || byte === 0x36 || byte === 0x3e || byte === 0x64 || byte === 0x65) {
      return failure("opcode-not-allowed", offset, bytes, "segment prefixes are not allowed");
    }
    break;
  }

  const op = bytes[cur.pos] as number;
  cur.pos += 1;

  if (op === 0x0f) {
    return decodeTwoByte(cur, offset, pfx);
  }
  if (pfx.f3) {
    return refuse(cur, offset, "f3");
  }
  const width = operandWidth(pfx);
  if (pfx.op16 && pfx.rexW) {
    return failure("opcode-not-allowed", offset, bytes, "a 66 prefix combined with REX.W is redundant");
  }

  if (op === 0xc5) return refuse(cur, offset, "c5");
  if (op === 0xc4) return refuse(cur, offset, "c4");
  if (op === 0x62) return refuse(cur, offset, "62");
  if (op === 0x82) return refuse(cur, offset, "82");
  if (op === 0xf4) return refuse(cur, offset, "f4");
  if (op === 0xcd) return refuse(cur, offset, "cd");

  const family = op & 0xf8;
  const form = op & 7;
  if (form <= 5) {
    if (family === 0x00) return decodeAlu(cur, offset, pfx, op, "add");
    if (family === 0x08) return decodeAlu(cur, offset, pfx, op, "or");
    if (family === 0x20) return decodeAlu(cur, offset, pfx, op, "and");
    if (family === 0x28) return decodeAlu(cur, offset, pfx, op, "sub");
    if (family === 0x30) return decodeAlu(cur, offset, pfx, op, "xor");
    if (family === 0x38) return decodeAlu(cur, offset, pfx, op, "cmp");
    if (family === 0x10 || family === 0x18) {
      return failure(
        "opcode-not-allowed",
        offset,
        bytes,
        `${family === 0x10 ? "adc" : "sbb"} is not part of the v1 leaf allowlist`,
      );
    }
  }

  // mov r/m, r and mov r, r/m
  if (op >= 0x88 && op <= 0x8b) {
    const byteOp = op === 0x88 || op === 0x8a;
    const opWidth: RegisterWidth = byteOp ? 8 : width;
    const toMem = op === 0x88 || op === 0x89;
    const op0r = readModRM(cur, pfx, widthBytes(opWidth), toMem ? "write" : "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const regOperand = regName(op0.reg, opWidth, pfx.rexPresent);
    const rmOperand = op0.mod === 3 ? regName(op0.rm, opWidth, pfx.rexPresent) : null;
    const reads: string[] = [];
    const writes: string[] = [];
    if (toMem) {
      reads.push(normalizeReg(regOperand));
      if (rmOperand !== null) writes.push(normalizeReg(rmOperand));
    } else {
      if (rmOperand !== null) reads.push(normalizeReg(rmOperand));
      writes.push(normalizeReg(regOperand));
    }
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, "mov", {
      dstReg: toMem ? rmOperand : regOperand,
      srcReg: toMem ? regOperand : rmOperand,
      opWidth,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op === 0x8d) {
    const op0r = readModRM(cur, pfx, widthBytes(width), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (op0.mod === 3) {
      return failure("opcode-not-allowed", offset, bytes, "lea with a register source is not encodable");
    }
    const dest = regName(op0.reg, width, pfx.rexPresent);
    return readableInsn(offset, cur, "lea", {
      dstReg: dest,
      opWidth: width,
      readsRegs: memRegs(op0.mem).map(normalizeReg),
      writesRegs: [normalizeReg(dest)],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op === 0x63) {
    if (!pfx.rexW) {
      return failure("opcode-not-allowed", offset, bytes, "63 without REX.W is arpl, not movsxd");
    }
    const op0r = readModRM(cur, pfx, 4, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dest = regName(op0.reg, 64, pfx.rexPresent);
    const src = op0.mod === 3 ? regName(op0.rm, 32, pfx.rexPresent) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, "movsx", {
      dstReg: dest,
      srcReg: src,
      opWidth: 64,
      srcWidth: 32,
      readsRegs: reads,
      writesRegs: [dest],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op === 0x69 || op === 0x6b) {
    const op0r = readModRM(cur, pfx, widthBytes(width), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, op === 0x6b ? 1 : width === 16 ? 2 : 4, true);
    if (typeof imm !== "number") return imm;
    const dest = regName(op0.reg, width, pfx.rexPresent);
    const src = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
    const reads: string[] = [normalizeReg(dest)];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, "imul", {
      dstReg: dest,
      srcReg: src,
      readsRegs: reads,
      writesRegs: [dest],
      immediate: imm,
      immediateU32: imm >= 0 && imm <= 0xffffffff ? imm : null,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op >= 0x70 && op <= 0x7f) {
    const imm = readImm(cur, 1, true);
    if (typeof imm !== "number") return imm;
    return readableInsn(offset, cur, "jcc", {
      condition: CONDITIONS[op & 0xf] as string,
      branchTarget: cur.pos + imm,
      branchKind: "jcc",
      conditional: true,
    });
  }

  if (op === 0x80 || op === 0x81 || op === 0x83) {
    return decodeGroup1(cur, offset, pfx, op);
  }

  if (op === 0x84 || op === 0x85) {
    const opWidth: RegisterWidth = op === 0x84 ? 8 : width;
    const op0r = readModRM(cur, pfx, widthBytes(opWidth), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const regName8 = regName(op0.reg, opWidth, pfx.rexPresent);
    const rmName8 = op0.mod === 3 ? regName(op0.rm, opWidth, pfx.rexPresent) : null;
    const reads: string[] = [normalizeReg(regName8)];
    if (rmName8 !== null) reads.push(normalizeReg(rmName8));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, "test", {
      dstReg: rmName8,
      srcReg: regName8,
      readsRegs: reads,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op === 0x86 || op === 0x87) {
    const opWidth: RegisterWidth = op === 0x86 ? 8 : width;
    const op0r = readModRM(cur, pfx, widthBytes(opWidth), "readwrite");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const regOperand = regName(op0.reg, opWidth, pfx.rexPresent);
    const rmOperand = op0.mod === 3 ? regName(op0.rm, opWidth, pfx.rexPresent) : null;
    const reads: string[] = [normalizeReg(regOperand)];
    const writes: string[] = [normalizeReg(regOperand)];
    if (rmOperand !== null) {
      reads.push(normalizeReg(rmOperand));
      writes.push(normalizeReg(rmOperand));
    }
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, "xchg", {
      dstReg: rmOperand,
      srcReg: regOperand,
      opWidth,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op === 0x90) {
    if (pfx.rexB) {
      // 90+rd is both `nop` and `xchg` with the accumulator. With REX.B the low three
      // bits select a register above rax, so the encoding is the exchange.
      const opWidth = width;
      const acc = regName(0, opWidth, pfx.rexPresent);
      const other = regName(8, opWidth, pfx.rexPresent);
      return readableInsn(offset, cur, "xchg", {
        opName: "xchg",
        dstReg: acc,
        srcReg: other,
        opWidth,
        readsRegs: [normalizeReg(acc), normalizeReg(other)],
        writesRegs: [normalizeReg(acc), normalizeReg(other)],
      });
    }
    return readableInsn(offset, cur, "nop", {});
  }

  if (op === 0x99) {
    // cdq, cqo and cwd sign-extend rax into rdx. The result is implicit, so the
    // instruction names no operand. The frozen profile refuses all three.
    const opWidth = width;
    const opName = pfx.rexW ? "cqo" : pfx.op16 ? "cwd" : "cdq";
    return readableInsn(offset, cur, "cdq", {
      opName,
      opWidth,
      readsRegs: [normalizeReg(regName(0, opWidth, pfx.rexPresent))],
      writesRegs: [regName(2, opWidth, pfx.rexPresent)],
    });
  }

  if (op === 0xa8 || op === 0xa9) {
    const opWidth: RegisterWidth = op === 0xa8 ? 8 : width;
    // Keep the width-specific name: `test al, 1` and `test eax, 1` are different
    // instructions, and normalizing the name here would make both read rax at 64 bits.
    const acc = regName(0, opWidth, pfx.rexPresent);
    const imm = readImm(cur, opWidth === 8 ? 1 : opWidth === 16 ? 2 : 4, true);
    if (typeof imm !== "number") return imm;
    return readableInsn(offset, cur, "test", {
      dstReg: acc,
      srcReg: null,
      opWidth,
      readsRegs: [normalizeReg(acc)],
      immediate: imm,
    });
  }

  if (op >= 0xb0 && op <= 0xb7) {
    const regIndex = (op & 7) + (pfx.rexB ? 8 : 0);
    const dest = regName(regIndex, 8, pfx.rexPresent);
    const imm = readImm(cur, 1, true);
    if (typeof imm !== "number") return imm;
    return readableInsn(offset, cur, "mov", {
      dstReg: dest,
      opWidth: 8,
      writesRegs: [normalizeReg(dest)],
      immediate: imm,
      immediateU32: imm >= 0 ? imm : null,
    });
  }

  if (op >= 0xb8 && op <= 0xbf) {
    const regIndex = (op & 7) + (pfx.rexB ? 8 : 0);
    const dest = regName(regIndex, width, pfx.rexPresent);
    const immWidth = width === 64 ? 8 : width === 16 ? 2 : 4;
    const immStart = cur.pos;
    const imm = readImm(cur, immWidth, true);
    if (typeof imm !== "number") return imm;
    let u32: number | null = imm >= 0 && imm <= 0xffffffff ? imm : null;
    let immediate: number | null = imm;
    if (immWidth === 8) {
      // A 64-bit immediate is stated only when a double holds it exactly, which is
      // every value in the safe-integer range. Read the two halves, sign-extend, and
      // state nothing rather than a rounded number when the value falls outside it.
      const low32 = readUIntLE(cur.bytes, immStart, 4) as number;
      const high32 = readUIntLE(cur.bytes, immStart + 4, 4) as number;
      const value =
        high32 < 0x80000000
          ? high32 * 4294967296 + low32
          : (high32 - 4294967296) * 4294967296 + low32;
      immediate = Number.isSafeInteger(value) ? value : null;
      u32 = high32 === 0 ? low32 : null;
    }
    return readableInsn(offset, cur, "mov", {
      dstReg: dest,
      opWidth: width,
      writesRegs: [normalizeReg(dest)],
      immediate,
      immediateU32: u32,
    });
  }

  if (op >= 0x50 && op <= 0x57) {
    if (pfx.op16) {
      return failure(
        "opcode-not-allowed",
        offset,
        bytes,
        "a 16-bit push is not part of the v1 leaf contract; push moves 8 bytes",
      );
    }
    const reg = normalizeReg(REG64[(op & 7) + (pfx.rexB ? 8 : 0)] as string);
    return readableInsn(offset, cur, "push", {
      readsRegs: [reg],
      stackDelta: -8,
      memAccess: [{ kind: "write", base: "rsp", index: null, scale: 1, disp: -8, width: 8, ripRelative: false }],
    });
  }

  if (op >= 0x58 && op <= 0x5f) {
    if (pfx.op16) {
      return failure(
        "opcode-not-allowed",
        offset,
        bytes,
        "a 16-bit pop is not part of the v1 leaf contract; pop moves 8 bytes",
      );
    }
    const reg = normalizeReg(REG64[(op & 7) + (pfx.rexB ? 8 : 0)] as string);
    return readableInsn(offset, cur, "pop", {
      dstReg: reg,
      writesRegs: [reg],
      stackDelta: 8,
      memAccess: [{ kind: "read", base: "rsp", index: null, scale: 1, disp: 0, width: 8, ripRelative: false }],
    });
  }

  if (op === 0xc0 || op === 0xc1 || op === 0xd0 || op === 0xd1 || op === 0xd2 || op === 0xd3) {
    return decodeShift(cur, offset, pfx, op);
  }

  if (op === 0xc3) {
    if (pfx.op16) {
      return failure(
        "opcode-not-allowed",
        offset,
        bytes,
        "a 16-bit ret (retw) is not part of the v1 leaf contract",
      );
    }
    return readableInsn(offset, cur, "ret", { terminates: true });
  }

  if (op === 0xcc) {
    return failure("opcode-not-allowed", offset, bytes, "int3 (0xcc) is trap padding, not code");
  }

  if (op === 0xc6 || op === 0xc7) {
    const opWidth: RegisterWidth = op === 0xc6 ? 8 : width;
    const op0r = readModRM(cur, pfx, widthBytes(opWidth), "write");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if ((op0.reg & 7) !== 0) {
      return failure("opcode-not-allowed", offset, bytes, "mov r/m, imm only has the /0 form");
    }
    const imm = readImm(cur, opWidth === 8 ? 1 : opWidth === 16 ? 2 : 4, true);
    if (typeof imm !== "number") return imm;
    const writes: string[] = [];
    let dest: string | null = null;
    if (op0.mod === 3) {
      dest = regName(op0.rm, opWidth, pfx.rexPresent);
      writes.push(normalizeReg(dest));
    }
    return readableInsn(offset, cur, "mov", {
      dstReg: dest,
      opWidth,
      writesRegs: writes,
      immediate: imm,
      immediateU32: imm >= 0 && imm <= 0xffffffff ? imm : null,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (op === 0xe8) {
    if (pfx.op16) {
      return failure(
        "opcode-not-allowed",
        offset,
        bytes,
        "a 16-bit call (66 e8) is not part of the zerolang contract; use 32-bit relative call",
      );
    }
    const imm = readImm(cur, 4, true);
    if (typeof imm !== "number") return imm;
    return readableInsn(offset, cur, "call", {
      opName: "call",
      opWidth: 64,
      branchTarget: cur.pos + imm,
      branchKind: "call",
      terminates: false,
      flagEffect: "clobber",
    });
  }

  if (op === 0xe9) {
    const imm = readImm(cur, 4, true);
    if (typeof imm !== "number") return imm;
    return readableInsn(offset, cur, "jmp", {
      branchTarget: cur.pos + imm,
      branchKind: "jmp",
      terminates: true,
    });
  }

  if (op === 0xeb) {
    const imm = readImm(cur, 1, true);
    if (typeof imm !== "number") return imm;
    return readableInsn(offset, cur, "jmp", {
      branchTarget: cur.pos + imm,
      branchKind: "jmp",
      terminates: true,
    });
  }

  if (op === 0xf6 || op === 0xf7) {
    return decodeGroup3(cur, offset, pfx, op);
  }

  if (op === 0xfe || op === 0xff) {
    const byteOp = op === 0xfe;
    const opWidth: RegisterWidth = byteOp ? 8 : width;
    const op0r = readModRM(cur, pfx, widthBytes(opWidth), "readwrite");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const group = op0.reg & 7;
    if (group !== 0 && group !== 1) {
      return failure(
        "opcode-not-allowed",
        offset,
        bytes,
        `group-${byteOp ? 4 : 5} /${group} (call, indirect jmp, push) is not allowed`,
      );
    }
    const dest = op0.mod === 3 ? regName(op0.rm, opWidth, pfx.rexPresent) : null;
    const reads = memRegs(op0.mem).map(normalizeReg);
    const writes: string[] = [];
    if (dest !== null) {
      reads.push(normalizeReg(dest));
      writes.push(normalizeReg(dest));
    }
    return readableInsn(offset, cur, "incdec", {
      opName: group === 0 ? "inc" : "dec",
      dstReg: dest,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  return failure(
    "opcode-not-allowed",
    offset,
    bytes,
    `opcode ${op.toString(16)} is outside the v1 leaf allowlist`,
  );
}

type InsnShape = {
  /** The instruction has a ModRM byte. */
  modrm: boolean;
  /** The ModRM /reg field names a register rather than selecting a form. */
  regIsRegister: boolean;
  /** A register is selected by the opcode's low three bits. */
  opcodeReg: boolean;
  /** The operand size follows the REX.W bit. */
  widen: boolean;
  /** The 66 prefix is a mandatory opcode selector (SSE2), not an operand-size override. */
  mandatory66: boolean;
  /** The ModRM /reg register, when there is one, is 8 bits wide. */
  byteReg: boolean;
  /** The ModRM r/m register, when mod is 3, is 8 bits wide. */
  byteRm: boolean;
  /** The opcode-selected register is 8 bits wide. */
  byteOpcodeReg: boolean;
};

function shape(
  modrm: boolean,
  regIsRegister: boolean,
  opcodeReg: boolean,
  widen: boolean,
  byteReg: boolean,
  byteRm: boolean,
  byteOpcodeReg: boolean,
  mandatory66: boolean = false,
): InsnShape {
  return { modrm, regIsRegister, opcodeReg, widen, mandatory66, byteReg, byteRm, byteOpcodeReg };
}

const SHAPE_NONE = shape(false, false, false, false, false, false, false);
const SHAPE_OPAQUE = shape(false, false, false, true, false, false, false);

/**
 * Whether the prefix bytes between `insnStart` and `opcodeAt` include a REX prefix with
 * the B bit set. Scanning stops at the instruction start, so a byte that ends the
 * previous instruction can never be read as a prefix of this one.
 */
function rexBBefore(bytes: readonly number[], opcodeAt: number, insnStart: number): boolean {
  let pos = opcodeAt - 1;
  while (pos >= insnStart) {
    const byte = bytes[pos] as number;
    if (byte === 0x66 || byte === 0xf3) {
      pos -= 1;
      continue;
    }
    if (byte >= 0x40 && byte <= 0x4f) {
      return (byte & 1) !== 0;
    }
    break;
  }
  return false;
}

function hasPrefixBefore(bytes: readonly number[], opcodeAt: number, insnStart: number, target: number): boolean {
  for (let pos = insnStart; pos < opcodeAt; pos++) {
    if ((bytes[pos] as number) === target) {
      return true;
    }
  }
  return false;
}

/**
 * What a REX prefix can change about the instruction after it, read from the opcode
 * alone. A set bit matters when it selects a register, widens an operand, or extends an
 * index; with no bit set, the prefix still matters before an instruction that names one
 * of the byte registers it renames (`ah` becomes `spl`).
 */
function shapeOf(bytes: readonly number[], opcodeAt: number, insnStart: number): InsnShape {
  const op = bytes[opcodeAt] as number;

  if (op === 0x0f) {
    const op2 = bytes[opcodeAt + 1] as number;
    const has66 = hasPrefixBefore(bytes, opcodeAt, insnStart, 0x66);
    const hasF3 = hasPrefixBefore(bytes, opcodeAt, insnStart, 0xf3);
    if (hasF3) {
      if (op2 === 0x2a || op2 === 0x2c || op2 === 0x2d) {
        return shape(true, true, false, true, false, false, false, false);
      }
      return shape(true, true, false, false, false, false, false, false);
    }
    if (has66) {
      if (op2 === 0x6e || op2 === 0x7e) {
        return shape(true, true, false, true, false, false, false, true);
      }
      if (
        op2 === 0x5b || op2 === 0x67 || op2 === 0x6b || op2 === 0x6f || op2 === 0x70 ||
        op2 === 0x7f || op2 === 0xd6 || op2 === 0xdb || op2 === 0xeb || op2 === 0xef ||
        op2 === 0xfa || op2 === 0xfe
      ) {
        return shape(true, true, false, false, false, false, false, true);
      }
    }
    if (
      (op2 >= 0x10 && op2 <= 0x17) ||
      op2 === 0x28 || op2 === 0x29 || op2 === 0x2e || op2 === 0x2f ||
      (op2 >= 0x50 && op2 <= 0x59) ||
      (op2 >= 0x5b && op2 <= 0x5f) ||
      op2 === 0xc2 || op2 === 0xc6
    ) {
      return shape(true, true, false, false, false, false, false, false);
    }
    if (op2 >= 0x40 && op2 <= 0x4f) return shape(true, true, false, true, false, false, false);
    if (op2 === 0xaf) return shape(true, true, false, true, false, false, false);
    if (op2 === 0xb6 || op2 === 0xbe) return shape(true, true, false, true, false, true, false);
    if (op2 === 0xb7 || op2 === 0xbf) return shape(true, true, false, true, false, false, false);
    if (op2 === 0x05) return SHAPE_NONE;
    if (op2 >= 0x80 && op2 <= 0x8f) return SHAPE_NONE;
    if (op2 >= 0x90 && op2 <= 0x9f) return shape(true, false, false, false, false, true, false);
    return SHAPE_OPAQUE;
  }

  const family = op & 0xf8;
  const form = op & 7;
  const isAlu =
    family === 0x00 || family === 0x08 || family === 0x10 || family === 0x18 ||
    family === 0x20 || family === 0x28 || family === 0x30 || family === 0x38;
  if (isAlu && form <= 5) {
    if (form === 4) return SHAPE_NONE; // accumulator and an 8-bit immediate
    if (form === 5) return shape(false, false, false, true, false, false, false);
    const byteOp = form === 0 || form === 2;
    return shape(true, true, false, !byteOp, byteOp, byteOp, false);
  }
  if (op >= 0x50 && op <= 0x5f) return shape(false, false, true, false, false, false, false);
  if (op === 0x63) return shape(true, true, false, true, false, false, false);
  if (op === 0x69 || op === 0x6b) return shape(true, true, false, true, false, false, false);
  if (op >= 0x70 && op <= 0x7f) return SHAPE_NONE;
  if (op === 0x80) return shape(true, false, false, false, false, true, false);
  if (op === 0x81) return shape(true, false, false, true, false, false, false);
  if (op === 0x83) return shape(true, false, false, true, false, false, false);
  if (op === 0x84) return shape(true, true, false, false, true, true, false);
  if (op === 0x85) return shape(true, true, false, true, false, false, false);
  if (op === 0x86) return shape(true, true, false, false, true, true, false);
  if (op === 0x87) return shape(true, true, false, true, false, false, false);
  if (op === 0x88 || op === 0x8a) return shape(true, true, false, false, true, true, false);
  if (op === 0x89 || op === 0x8b) return shape(true, true, false, true, false, false, false);
  if (op === 0x8d) return shape(true, true, false, true, false, false, false);
  // 90+rd is `nop` until REX.B selects a register above rax. Only that exchange has a
  // register for REX.B to select and a width for 66 or REX.W to change, so without the
  // bit the shape offers neither and the prefixes stay redundant.
  if (op === 0x90) {
    return rexBBefore(bytes, opcodeAt, insnStart)
      ? shape(false, false, true, true, false, false, false)
      : SHAPE_NONE;
  }
  if (op === 0x99) return shape(false, false, false, true, false, false, false);
  if (op === 0xa8) return SHAPE_NONE;
  if (op === 0xa9) return shape(false, false, false, true, false, false, false);
  if (op >= 0xb0 && op <= 0xb7) return shape(false, false, true, false, false, false, true);
  if (op >= 0xb8 && op <= 0xbf) return shape(false, false, true, true, false, false, false);
  if (op === 0xc0) return shape(true, false, false, false, false, true, false);
  if (op === 0xc1) return shape(true, false, false, true, false, false, false);
  if (op === 0xc3) return SHAPE_NONE;
  if (op === 0xc6) return shape(true, false, false, false, false, true, false);
  if (op === 0xc7) return shape(true, false, false, true, false, false, false);
  if (op === 0xd0 || op === 0xd2) return shape(true, false, false, false, false, true, false);
  if (op === 0xd1 || op === 0xd3) return shape(true, false, false, true, false, false, false);
  if (op === 0xe9 || op === 0xeb) return SHAPE_NONE;
  if (op === 0xf6) return shape(true, false, false, false, false, true, false);
  if (op === 0xf7) return shape(true, false, false, true, false, false, false);
  if (op === 0xfe) return shape(true, false, false, false, false, true, false);
  if (op === 0xff) return shape(true, false, false, true, false, false, false);
  return SHAPE_OPAQUE;
}

/**
 * Whether the REX prefix at `offset` changes nothing about the instruction it precedes.
 *
 * A set bit changes nothing when the instruction has no register, width, or index for it
 * to select, so a prefix that carries such a bit is refused as redundant. A prefix with
 * no bit set is refused too, unless it renames one of the byte registers the instruction
 * names (`ah` becomes `spl`).
 */
function opcodePosition(bytes: readonly number[], offset: number): number {
  let pos = offset;
  while (pos < bytes.length) {
    const byte = bytes[pos] as number;
    if (byte === 0x66 || byte === 0xf3 || (byte >= 0x40 && byte <= 0x4f)) {
      pos += 1;
      continue;
    }
    break;
  }
  return pos;
}

function rexPrefixProblem(bytes: readonly number[], offset: number): string {
  let pos = offset;
  let rex = -1;
  while (pos < bytes.length) {
    const byte = bytes[pos] as number;
    if (byte === 0x66 || byte === 0xf3) {
      pos += 1;
      continue;
    }
    if (byte >= 0x40 && byte <= 0x4f) {
      rex = byte;
      pos += 1;
      continue;
    }
    break;
  }
  if (rex < 0) {
    return "";
  }
  const w = (rex & 8) !== 0;
  const r = (rex & 4) !== 0;
  const x = (rex & 2) !== 0;
  const b = (rex & 1) !== 0;
  const shapeHere = shapeOf(bytes, pos, offset);
  // A two-byte opcode puts its ModRM byte one position later.
  const modrmAt = (bytes[pos] as number) === 0x0f ? pos + 2 : pos + 1;
  const modrm = shapeHere.modrm && modrmAt < bytes.length ? (bytes[modrmAt] as number) : -1;
  const mod = modrm < 0 ? 0 : modrm >> 6;
  const rmLow = modrm < 0 ? 0 : modrm & 7;
  const regLow = modrm < 0 ? 0 : (modrm >> 3) & 7;

  let sib = false;
  let baseRegister = false;
  if (modrm >= 0 && mod !== 3) {
    if (rmLow === 4 && modrmAt + 1 < bytes.length) {
      sib = true;
      const sibByte = bytes[modrmAt + 1] as number;
      baseRegister = !((sibByte & 7) === 5 && mod === 0);
    } else if (!(mod === 0 && rmLow === 5)) {
      baseRegister = true;
    }
  }
  const rmRegister = modrm >= 0 && mod === 3;
  const opcodeRegister = (bytes[pos] as number) & 7;

  // Every set bit has to change the instruction; a set bit that selects and widens
  // nothing is a redundant bit. A prefix with no bit set is refused unless it renames a
  // byte register the instruction names.
  const redundantBit =
    (w && !shapeHere.widen) ||
    (r && !shapeHere.regIsRegister) ||
    (x && !sib) ||
    (b && !(shapeHere.opcodeReg || rmRegister || baseRegister));
  if (redundantBit) {
    return "a set bit of the REX prefix changes nothing about this instruction";
  }
  if (!w && !r && !x && !b) {
    const renamesByte =
      (shapeHere.byteReg && shapeHere.regIsRegister && regLow >= 4) ||
      (shapeHere.byteRm && rmRegister && rmLow >= 4) ||
      (shapeHere.byteOpcodeReg && opcodeRegister >= 4);
    if (!renamesByte) {
      return "the REX prefix changes nothing about this instruction";
    }
  }
  return "";
}

export function decodeLeaf(bytes: readonly number[]): DecodeResult {
  const insns: DecodedInsn[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const result = decodeOne(bytes, offset);
    if ("ok" in result && result.ok === false) {
      return result;
    }
    const insn = result as DecodedInsn;
    if (insn.length <= 0) {
      return failure("undecodable", offset, bytes, "zero-length instruction");
    }
    if ((bytes[offset] as number) === 0x66) {
      // The 66 prefix matters only where the operand size follows it, or where it is a
      // mandatory SSE2 opcode selector.
      const shapeHere = shapeOf(bytes, opcodePosition(bytes, offset), offset);
      if (!shapeHere.widen && !shapeHere.mandatory66) {
        return failure(
          "opcode-not-allowed",
          offset,
          bytes,
          "a 66 prefix is not allowed on this instruction",
        );
      }
    }
    const rexProblem = rexPrefixProblem(bytes, offset);
    if (rexProblem !== "") {
      return failure("opcode-not-allowed", offset, bytes, rexProblem);
    }
    insns.push(insn);
    offset += insn.length;
  }
  return { ok: true, insns };
}

export { CALLER_SAVED, CALLEE_SAVED, widthOfReg };
