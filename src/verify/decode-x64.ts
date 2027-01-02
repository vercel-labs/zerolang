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
import type {
  Arm64ExtendKind,
  Arm64OperandModifier,
  Arm64ShiftKind,
  BranchKind,
  DecodeFailure,
  DecodeResult,
  DecodeSuccess,
  DecodedInsn,
  FlagEffect,
  MemAccess,
  RequiredAlign,
  SubRegKind,
} from "../arch/insn.ts";
import { readIntLE, readUIntLE, sliceHex } from "./bytes.ts";
import { deriveX64FormKeyFromDecoded } from "./isa-policy.ts";
import {
  CALLER_SAVED,
  CALLEE_SAVED,
  REFUSED_OPCODES,
  REG64,
  maskName,
  normalizeReg,
  regName,
  vectorName,
  widthOfReg,
  xmmName,
  type OperandWidth,
  type RegisterWidth,
  type VectorWidth,
} from "./isa-profile.ts";

export type {
  Arm64ExtendKind,
  Arm64OperandModifier,
  Arm64ShiftKind,
  BranchKind,
  DecodeFailure,
  DecodeResult,
  DecodeSuccess,
  DecodedInsn,
  FlagEffect,
  MemAccess,
  SubRegKind,
};

type Cursor = { bytes: readonly number[]; pos: number };

type PrefixState = {
  rexPresent: boolean;
  rexW: boolean;
  rexR: boolean;
  rexX: boolean;
  rexB: boolean;
  op16: boolean;
  f3: boolean;
  f2: boolean;
  lockPrefix: boolean;
  addr32?: boolean;
  csSeg?: boolean;
  extraOp16?: boolean;
  segPrefix?: "fs" | "gs";
  notrack?: boolean;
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
  if (name === null || width === 128 || width === 256 || width === 512) {
    return null;
  }
  if (width === 64) return "full64";
  if (width === 32) return "low32";
  if (width === 16) return "low16";
  if (name === "ah" || name === "ch" || name === "dh" || name === "bh") return "high8";
  return "low8";
}

function failure(
  code: string,
  offset: number,
  bytes: readonly number[],
  message: string,
  reason?: string,
): DecodeFailure {
  if (reason !== undefined) {
    return { ok: false, code, offset, bytesHex: sliceHex(bytes, offset, offset + 8), message, reason };
  }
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
    immediateLo: null,
    immediateHi: null,
    condition: null,
    dstReg: null,
    srcReg: null,
    srcReg2: null,
    readsRegs: [],
    writesRegs: [],
    branchTarget: null,
    branchKind: null,
    memAccess: [],
    immediate: null,
    stackDelta: 0,
    terminates: false,
    conditional: false,
    lockPrefix: false,
    operandModifier: false,
    writeback: "none",
  };
  if (extras.opName !== undefined) insn.opName = extras.opName;
  if (extras.opWidth !== undefined) insn.opWidth = extras.opWidth;
  if (extras.srcWidth !== undefined) insn.srcWidth = extras.srcWidth;
  if (extras.flagEffect !== undefined) insn.flagEffect = extras.flagEffect;
  if (extras.immediateU32 !== undefined) insn.immediateU32 = extras.immediateU32;
  if (extras.immediateLo !== undefined) insn.immediateLo = extras.immediateLo;
  if (extras.immediateHi !== undefined) insn.immediateHi = extras.immediateHi;
  if (extras.dstSubReg !== undefined) insn.dstSubReg = extras.dstSubReg;
  if (extras.srcSubReg !== undefined) insn.srcSubReg = extras.srcSubReg;
  if (extras.condition !== undefined) insn.condition = extras.condition;
  if (extras.lockPrefix !== undefined) insn.lockPrefix = extras.lockPrefix;
  if (extras.addr32 !== undefined) insn.addr32 = extras.addr32;
  if (extras.shiftCountKind !== undefined) insn.shiftCountKind = extras.shiftCountKind;
  if (extras.ctrlReg !== undefined) insn.ctrlReg = extras.ctrlReg;
  if (extras.evexMask !== undefined) insn.evexMask = extras.evexMask;
  if (extras.evexZeroing !== undefined) insn.evexZeroing = extras.evexZeroing;
  if (extras.evexBroadcast !== undefined) insn.evexBroadcast = extras.evexBroadcast;

  if (extras.dstReg !== undefined) insn.dstReg = extras.dstReg;
  if (extras.srcReg !== undefined) insn.srcReg = extras.srcReg;
  if (extras.srcReg2 !== undefined) insn.srcReg2 = extras.srcReg2;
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
  if (insn.memAccess.length > 0) {
    const withAlign: MemAccess[] = [];
    for (let i = 0; i < insn.memAccess.length; i++) {
      const m = insn.memAccess[i] as MemAccess;
      const req = m.requiredAlign ?? requiredAlignForX64Mem(insn.opClass, insn.opName, m.width);
      withAlign.push({
        kind: m.kind,
        base: m.base,
        index: m.index,
        scale: m.scale,
        disp: m.disp,
        width: m.width,
        ripRelative: m.ripRelative,
        indexSigned32: m.indexSigned32,
        requiredAlign: req,
      });
    }
    insn.memAccess = withAlign;
  }
  insn.formKey = deriveX64FormKeyFromDecoded(insn);
  return insn;
}

/**
 * The alignment a memory operand requires, from the form and its access width. Legacy SSE
 * and VEX aligned moves require their vector width; the unaligned moves and every VEX
 * non-move vector operand require byte alignment only.
 */
export function requiredAlignForX64Mem(opClass: string, opName: string, width: number): RequiredAlign {
  if (opName === "cmpxchg16b") {
    return 16;
  }
  if (opName === "vmovdqa64" || opName === "vmovdqa32") {
    if (width === 64) return 64;
    if (width === 32) return 32;
    return 16;
  }
  if (opName === "vmovdqa" || opName === "vmovaps" || opName === "vmovapd") {
    return width === 64 ? 64 : width === 32 ? 32 : 16;
  }
  if (opName === "movdqa" || opName === "movaps" || opName === "movapd") {
    return 16;
  }
  if (opName === "movdqu" || opName === "movups" || opName === "movupd" || opName === "lddqu") {
    return 1;
  }
  if (opName === "vmovdqu" || opName === "vmovups" || opName === "vmovupd") {
    return 1;
  }
  if (opClass.startsWith("sse_") && width === 16) {
    return 16;
  }
  if (opClass === "crypto" && !opName.startsWith("v") && width === 16) {
    return 16;
  }
  return 1;
}
function defaultFlagEffect(opName: string): FlagEffect {
  if (opName === "cmp") return "cmp";
  if (opName === "test") return "test";
  if (opName === "add" || opName === "sub" || opName === "adc" || opName === "sbb" || opName === "adcx" || opName === "adox") return "clobber";
  if (opName === "and" || opName === "or" || opName === "xor") return "zero_only";
  if (opName === "inc" || opName === "dec") return "zero_only";
  if (opName === "bsf" || opName === "bsr") return "zero_only";
  if (
    opName === "rol" ||
    opName === "ror" ||
    opName === "rcl" ||
    opName === "rcr" ||
    opName === "bt" ||
    opName === "bts" ||
    opName === "btr" ||
    opName === "btc" ||
    opName === "clc" ||
    opName === "stc" ||
    opName === "cmc" ||
    opName === "cld" ||
    opName === "std" ||
    opName === "popfq" ||
    opName === "xadd" ||
    opName === "cmpxchg" ||
    opName === "cmpxchg16b" ||
    opName === "popcnt" ||
    opName === "tzcnt" ||
    opName === "lzcnt" ||
    opName === "andn" ||
    opName === "blsi" ||
    opName === "blsmsk" ||
    opName === "blsr" ||
    opName === "bzhi" ||
    opName === "bextr" ||
    opName === "comiss" ||
    opName === "comisd" ||
    opName === "ucomiss" ||
    opName === "ucomisd" ||
    opName === "vptest" ||
    opName === "kortestb" ||
    opName === "kortestw" ||
    opName === "kortestd" ||
    opName === "kortestq" ||
    opName === "syscall" ||
    opName === "scasb" ||
    opName === "scasw" ||
    opName === "scasd" ||
    opName === "scasq" ||
    opName === "cmpsb" ||
    opName === "cmpsw" ||
    opName === "cmpsd" ||
    opName === "cmpsq"
  ) {
    return "clobber";
  }
  if (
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
    "undecodable",
    offset,
    cur.bytes,
    `opcode ${opcodeHex} is not decoded by this build`,
    "unimplemented-opcode",
  );
}

type ModRMResult = { ok: true; op: Operand } | DecodeFailure;

function readModRM(
  cur: Cursor,
  pfx: PrefixState,
  width: number,
  kind: MemAccess["kind"],
  dispScale: number = 1,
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

  const addrReg = (idx: number): string => (pfx.addr32 === true ? regName(idx, 32, false) : (REG64[idx] as string));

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
      index = addrReg(indexLow + (pfx.rexX ? 8 : 0));
    }
    if (baseLow === 5 && mod === 0) {
      if (!need(cur, 4)) {
        return failure("undecodable", cur.pos, cur.bytes, "truncated disp32 in SIB");
      }
      disp = readIntLE(cur.bytes, cur.pos, 4);
      cur.pos += 4;
    } else {
      base = addrReg(baseLow + (pfx.rexB ? 8 : 0));
    }
  } else if (mod === 0 && rmLow === 5) {
    if (pfx.addr32 === true) {
      return failure("opcode-not-allowed", cur.pos, cur.bytes, "eip-relative addressing is not allowed");
    }
    ripRelative = true;
    if (!need(cur, 4)) {
      return failure("undecodable", cur.pos, cur.bytes, "truncated rip-relative disp32");
    }
    disp = readIntLE(cur.bytes, cur.pos, 4);
    cur.pos += 4;
  } else {
    base = addrReg(rmLow + (pfx.rexB ? 8 : 0));
  }

  if (mod === 1) {
    if (!need(cur, 1)) {
      return failure("undecodable", cur.pos, cur.bytes, "truncated disp8");
    }
    disp = readIntLE(cur.bytes, cur.pos, 1) * dispScale;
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
  locked: boolean = false,
): DecodedInsn | DecodeFailure {
  const form = op & 7;
  const width = operandWidth(pfx);

  if (form === 4 || form === 5) {
    const accName = regName(0, form === 4 ? 8 : width, pfx.rexPresent);
    const immWidth = form === 4 ? 1 : width === 16 ? 2 : 4;
    const imm = readImm(cur, immWidth, true);
    if (typeof imm !== "number") return imm;
    const writes = name === "cmp" ? [] : [normalizeReg(accName)];
    const aluClass = name === "cmp" ? "cmp" : name === "adc" ? "adc" : name === "sbb" ? "sbb" : "alu";
    return readableInsn(offset, cur, aluClass, {
      opName: name,
      dstReg: accName,
      srcReg: null,
      readsRegs: [normalizeReg(accName)],
      lockPrefix: locked,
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
  /* `cmp r/m, r` computes r/m - r, so the architectural order of its operands is the r/m side
   * first. The list above is built in encoding order, which puts the ModRM reg field (the source
   * here) first; anything that reads readsRegs as the operands in the order the instruction
   * computes them would subtract the other way round and refine the wrong register. */
  if (name === "cmp" && rmIsDest && rmOperand !== null) {
    reads[0] = normalizeReg(rmOperand);
    reads[1] = normalizeReg(regOperand);
  }

  if (name !== "cmp") {
    if (rmIsDest && rmOperand !== null) {
      writes.push(normalizeReg(rmOperand));
    } else if (rmIsDest) {
      // memory destination: no register write
    } else {
      writes.push(normalizeReg(regOperand));
    }
  }

  const aluClass = name === "cmp" ? "cmp" : name === "adc" ? "adc" : name === "sbb" ? "sbb" : "alu";
  return readableInsn(offset, cur, aluClass, {
    opName: name,
    dstReg: rmIsDest ? rmOperand : regOperand,
    srcReg: rmIsDest ? regOperand : rmOperand,
    lockPrefix: locked,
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
  extraReads?: readonly string[],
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
  if (extraReads !== undefined) {
    for (let i = 0; i < extraReads.length; i++) {
      const er = extraReads[i] as string;
      if (reads.indexOf(er) < 0) reads.push(er);
    }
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
  hasImm: boolean = false,
  rmIsGprDstOverride?: boolean,
  requireMemRm: boolean = false,
): DecodedInsn | DecodeFailure {
  // When gprIsDst is true and rmIsGprDst is true (movd/movq 66 0F 7E, pextrb/w/d/q 66 0F 3A 14..16),
  // ModRM r/m is the GPR/mem destination and ModRM /reg is the XMM source. For cvttss2si/cvtss2si/
  // movmskps/pextrw (66 0F C5), ModRM /reg is the GPR destination and ModRM r/m is the XMM/mem source.
  const rmIsGprDst = rmIsGprDstOverride ?? (gprIsDst && (opName === "movd" || opName === "movq"));
  const memKind: MemAccess["kind"] = rmIsGprDst ? "write" : "read";
  const op0r = readModRM(cur, pfx, memBytes, memKind);
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  if (requireRegRm && op0.mod !== 3) {
    return failure("opcode-not-allowed", offset, cur.bytes, `${opName} requires a register source operand`);
  }
  if (requireMemRm && op0.mod === 3) {
    return failure("opcode-not-allowed", offset, cur.bytes, `${opName} requires a memory destination operand`);
  }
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

  let imm: number | null = null;
  if (hasImm) {
    const immRes = readImm(cur, 1, false);
    if (typeof immRes !== "number") return immRes;
    imm = immRes;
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
    immediate: imm,
    immediateU32: imm,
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
    if (op2 === 0x1e) {
      if (pfx.op16 || pfx.rexPresent || pfx.lockPrefix) {
        return failure("opcode-not-allowed", offset, cur.bytes, "endbr64 is encoded as f3 0f 1e fa only");
      }
      if (!need(cur, 1)) {
        return failure("undecodable", offset, cur.bytes, "truncated endbr64 encoding");
      }
      const modrm = cur.bytes[cur.pos] as number;
      if (modrm !== 0xfa) {
        return failure("opcode-not-allowed", offset, cur.bytes, "two-byte opcode f3 0f 1e is only allowed as endbr64 (f3 0f 1e fa)");
      }
      cur.pos += 1;
      return readableInsn(offset, cur, "cet_endbr", { opName: "endbr64" });
    }
    if (op2 === 0x10) {
      // movss xmm, xmm preserves the upper 96 bits of dst, while movss xmm, m32 zeros them.
      const isReg = need(cur, 1) && ((cur.bytes[cur.pos] as number) >> 6) === 3;
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movss", 4, false, isReg, true, false, "none");
    }
    if (op2 === 0x11) {
      // movss xmm, xmm preserves the upper 96 bits of dst (ModRM r/m), while movss m32, xmm stores 4 bytes.
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movss", 4, true, true, true, false, "none");
    }
    if (op2 === 0x12) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "movsldup", 16, false, false, true, false, "none");
    if (op2 === 0x16) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "movshdup", 16, false, false, true, false, "none");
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
    if (op2 === 0x5a) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtss2sd", 4, false, true, true, false, "none");
    if (op2 === 0x5b) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvttps2dq", 16, false, false, true, false, "none");
    if (op2 === 0x5c) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "subss", 4, false, true, true, false, "none");
    if (op2 === 0x5d) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "minss", 4, false, true, true, false, "none");
    if (op2 === 0x5e) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "divss", 4, false, true, true, false, "none");
    if (op2 === 0x5f) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "maxss", 4, false, true, true, false, "none");
    if (op2 === 0x6f) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movdqu", 16, false, false, true, false, "none");
    if (op2 === 0x70) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "pshufhw", 16, false, false, true, true, "none");
    if (op2 === 0x7e) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movq", 8, false, false, true, false, "none");
    if (op2 === 0x7f) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movdqu", 16, true, false, true, false, "none");
    if (op2 === 0xc2) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "cmpss", 4, false, true, true, true, "none");
    if (op2 === 0xe6) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtdq2pd", 8, false, false, true, false, "none");
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `two-byte opcode f3 0f ${op2.toString(16)} is outside the v1 leaf allowlist`,
    );
  }

  // 66 0F: SSE2 double-precision moves/compares/bitwise, integer XMM operations, movd/movq, cvtps2dq
  if (pfx.op16) {
    if (op2 === 0x10) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movupd", 16, false, false, true, false, "none");
    if (op2 === 0x11) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movupd", 16, true, false, true, false, "none");
    if (op2 === 0x12 || op2 === 0x16) {
      if (!need(cur, 1)) return failure("undecodable", cur.pos, cur.bytes, "truncated ModRM byte");
      const name = op2 === 0x12 ? "movlpd" : "movhpd";
      if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
        return failure("undecodable", offset, cur.bytes, `${name} load requires a memory source operand`);
      }
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", name, 8, false, true, true, false, "none");
    }
    if (op2 === 0x13 || op2 === 0x17) {
      if (!need(cur, 1)) return failure("undecodable", cur.pos, cur.bytes, "truncated ModRM byte");
      const name = op2 === 0x13 ? "movlpd" : "movhpd";
      if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
        return failure("undecodable", offset, cur.bytes, `${name} store requires a memory destination`);
      }
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", name, 8, true, false, true, false, "none");
    }
    if (op2 === 0x28) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movapd", 16, false, false, true, false, "none");
    if (op2 === 0x29) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movapd", 16, true, false, true, false, "none");
    if (op2 === 0x2e) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "ucomisd", 8, false, true, false, false, "clobber");
    if (op2 === 0x2f) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "comisd", 8, false, true, false, false, "clobber");
    if (op2 === 0x54) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "andpd", 16, false, true, true, false, "none");
    if (op2 === 0x55) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "andnpd", 16, false, true, true, false, "none");
    if (op2 === 0x56) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "orpd", 16, false, true, true, false, "none");
    if (op2 === 0x57) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "xorpd", 16, false, true, true, false, "none");
    if (op2 === 0x14) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "unpcklpd", 16, false, true, true, false, "none");
    if (op2 === 0x15) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "unpckhpd", 16, false, true, true, false, "none");
    if (op2 === 0x50) return decodeSseXmmGpr(cur, offset, pfx, "sse_fp", "movmskpd", 32, true, 16, false, true);
    if (op2 === 0x51) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "sqrtpd", 16, false, false, true, false, "none");
    if (op2 === 0x58) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "addpd", 16, false, true, true, false, "none");
    if (op2 === 0x59) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "mulpd", 16, false, true, true, false, "none");
    if (op2 === 0x5a) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "cvtpd2ps", 16, false, false, true, false, "none");
    if (op2 === 0x5c) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "subpd", 16, false, true, true, false, "none");
    if (op2 === 0x5d) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "minpd", 16, false, true, true, false, "none");
    if (op2 === 0x5e) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "divpd", 16, false, true, true, false, "none");
    if (op2 === 0x5f) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "maxpd", 16, false, true, true, false, "none");
    if (op2 === 0xc2) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "cmppd", 16, false, true, true, true, "none");
    if (op2 === 0xc4) {
      if (pfx.rexW) {
        return failure("opcode-not-allowed", offset, cur.bytes, "pinsrw does not take REX.W");
      }
      return decodeSseXmmGpr(cur, offset, pfx, "sse_shuffle", "pinsrw", 32, false, 2, true, false, true);
    }
    if (op2 === 0xc5) {
      if (pfx.rexW) {
        return failure("opcode-not-allowed", offset, cur.bytes, "pextrw does not take REX.W");
      }
      return decodeSseXmmGpr(cur, offset, pfx, "sse_shuffle", "pextrw", 32, true, 16, false, true, true, false);
    }
    if (op2 === 0xc6) return decodeSseXmmRm(cur, offset, pfx, "sse_fp", "shufpd", 16, false, true, true, true, "none");
    if (op2 === 0x5b) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtps2dq", 16, false, false, true, false, "none");
    if (op2 === 0x60) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "punpcklbw", 16, false, true, true, false, "none");
    if (op2 === 0x61) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "punpcklwd", 16, false, true, true, false, "none");
    if (op2 === 0x62) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "punpckldq", 16, false, true, true, false, "none");
    if (op2 === 0x63) return decodeSseXmmRm(cur, offset, pfx, "sse_pack", "packsswb", 16, false, true, true, false, "none");
    if (op2 === 0x64) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "pcmpgtb", 16, false, true, true, false, "none");
    if (op2 === 0x65) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "pcmpgtw", 16, false, true, true, false, "none");
    if (op2 === 0x66) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "pcmpgtd", 16, false, true, true, false, "none");
    if (op2 === 0x67) return decodeSseXmmRm(cur, offset, pfx, "sse_pack", "packuswb", 16, false, true, true, false, "none");
    if (op2 === 0x68) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "punpckhbw", 16, false, true, true, false, "none");
    if (op2 === 0x69) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "punpckhwd", 16, false, true, true, false, "none");
    if (op2 === 0x6a) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "punpckhdq", 16, false, true, true, false, "none");
    if (op2 === 0x6b) return decodeSseXmmRm(cur, offset, pfx, "sse_pack", "packssdw", 16, false, true, true, false, "none");
    if (op2 === 0x6c) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "punpcklqdq", 16, false, true, true, false, "none");
    if (op2 === 0x6d) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "punpckhqdq", 16, false, true, true, false, "none");
    if (op2 === 0x6e) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_mov", pfx.rexW ? "movq" : "movd", gw, false, widthBytes(gw), false, false);
    }
    if (op2 === 0x6f) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movdqa", 16, false, false, true, false, "none");
    if (op2 === 0x70) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "pshufd", 16, false, false, true, true, "none");
    if (op2 === 0x71 || op2 === 0x72 || op2 === 0x73) return decodeSseShiftImm(cur, offset, pfx, op2);
    if (op2 === 0x74) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "pcmpeqb", 16, false, true, true, false, "none");
    if (op2 === 0x75) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "pcmpeqw", 16, false, true, true, false, "none");
    if (op2 === 0x76) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "pcmpeqd", 16, false, true, true, false, "none");
    if (op2 === 0x7e) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_mov", pfx.rexW ? "movq" : "movd", gw, true, widthBytes(gw), false, false);
    }
    if (op2 === 0x7f) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movdqa", 16, true, false, true, false, "none");
    if (op2 === 0xd1) return decodeSseXmmRm(cur, offset, pfx, "sse_shift", "psrlw", 16, false, true, true, false, "none");
    if (op2 === 0xd2) return decodeSseXmmRm(cur, offset, pfx, "sse_shift", "psrld", 16, false, true, true, false, "none");
    if (op2 === 0xd3) return decodeSseXmmRm(cur, offset, pfx, "sse_shift", "psrlq", 16, false, true, true, false, "none");
    if (op2 === 0xd4) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "paddq", 16, false, true, true, false, "none");
    if (op2 === 0xd5) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmullw", 16, false, true, true, false, "none");
    if (op2 === 0xd6) return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movq", 8, true, false, true, false, "none");
    if (op2 === 0xd7) return decodeSseXmmGpr(cur, offset, pfx, "sse_bitmask", "pmovmskb", 32, true, 16, false, true);
    if (op2 === 0xd8) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubusb", 16, false, true, true, false, "none");
    if (op2 === 0xd9) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubusw", 16, false, true, true, false, "none");
    if (op2 === 0xda) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pminub", 16, false, true, true, false, "none");
    if (op2 === 0xdb) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "pand", 16, false, true, true, false, "none");
    if (op2 === 0xdc) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "paddusb", 16, false, true, true, false, "none");
    if (op2 === 0xdd) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "paddusw", 16, false, true, true, false, "none");
    if (op2 === 0xde) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmaxub", 16, false, true, true, false, "none");
    if (op2 === 0xdf) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "pandn", 16, false, true, true, false, "none");
    if (op2 === 0xe0) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pavgb", 16, false, true, true, false, "none");
    if (op2 === 0xe1) return decodeSseXmmRm(cur, offset, pfx, "sse_shift", "psraw", 16, false, true, true, false, "none");
    if (op2 === 0xe2) return decodeSseXmmRm(cur, offset, pfx, "sse_shift", "psrad", 16, false, true, true, false, "none");
    if (op2 === 0xe3) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pavgw", 16, false, true, true, false, "none");
    if (op2 === 0xe4) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmulhuw", 16, false, true, true, false, "none");
    if (op2 === 0xe5) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmulhw", 16, false, true, true, false, "none");
    if (op2 === 0xe6) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvttpd2dq", 16, false, false, true, false, "none");
    if (op2 === 0xe8) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubsb", 16, false, true, true, false, "none");
    if (op2 === 0xe9) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubsw", 16, false, true, true, false, "none");
    if (op2 === 0xea) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pminsw", 16, false, true, true, false, "none");
    if (op2 === 0xeb) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "por", 16, false, true, true, false, "none");
    if (op2 === 0xec) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "paddsb", 16, false, true, true, false, "none");
    if (op2 === 0xed) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "paddsw", 16, false, true, true, false, "none");
    if (op2 === 0xee) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmaxsw", 16, false, true, true, false, "none");
    if (op2 === 0xef) return decodeSseXmmRm(cur, offset, pfx, "sse_bitwise", "pxor", 16, false, true, true, false, "none");
    if (op2 === 0xf1) return decodeSseXmmRm(cur, offset, pfx, "sse_shift", "psllw", 16, false, true, true, false, "none");
    if (op2 === 0xf2) return decodeSseXmmRm(cur, offset, pfx, "sse_shift", "pslld", 16, false, true, true, false, "none");
    if (op2 === 0xf3) return decodeSseXmmRm(cur, offset, pfx, "sse_shift", "psllq", 16, false, true, true, false, "none");
    if (op2 === 0xf4) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmuludq", 16, false, true, true, false, "none");
    if (op2 === 0xf5) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmaddwd", 16, false, true, true, false, "none");
    if (op2 === 0xf6) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psadbw", 16, false, true, true, false, "none");
    if (op2 === 0xf8) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubb", 16, false, true, true, false, "none");
    if (op2 === 0xf9) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubw", 16, false, true, true, false, "none");
    if (op2 === 0xfa) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubd", 16, false, true, true, false, "none");
    if (op2 === 0xfb) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psubq", 16, false, true, true, false, "none");
    if (op2 === 0xfc) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "paddb", 16, false, true, true, false, "none");
    if (op2 === 0xfd) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "paddw", 16, false, true, true, false, "none");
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
  if (op2 === 0x5a) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtps2pd", 8, false, false, true, false, "none");
  if (op2 === 0x5b) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtdq2ps", 16, false, false, true, false, "none");
  if (op2 === 0x5c) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "subps", 16, false, true, true, false, "none");
  if (op2 === 0x5d) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "minps", 16, false, true, true, false, "none");
  if (op2 === 0x5e) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "divps", 16, false, true, true, false, "none");
  if (op2 === 0x5f) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "maxps", 16, false, true, true, false, "none");
  if (op2 === 0xc2) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "cmpps", 16, false, true, true, true, "none");
  if (op2 === 0xc6) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "shufps", 16, false, true, true, true, "none");
  return null;
}

/**
 * The VEX and EVEX encodings.
 *
 * A VEX or EVEX byte string carries its own prefix fields, so nothing here reads the
 * legacy PrefixState. Only the REX extension bits are copied in, because the three
 * encodings spell them the same way. Every form is named in `VECTOR_FORMS`; anything
 * those tables do not name is refused, because a form this decoder reads has to be one
 * the second decoder and the outside decoder also read the same way.
 */
type VecState = {
  /** The opcode map: 1 is 0F, 2 is 0F38, 3 is 0F3A. */
  map: number;
  /** The mandatory prefix field: 0 none, 1 66, 2 F3, 3 F2. */
  pp: number;
  w: boolean;
  /** The vector length the L or L'L field asks for. */
  ll: VectorWidth;
  /** The vvvv field, already inverted into a register index. */
  vvvv: number;
  rexR: boolean;
  rexX: boolean;
  rexB: boolean;
  /** EVEX R' bit (high-bank bit 4 of ModRM.reg: selects zmm16..zmm31). */
  rexR2: boolean;
  evex: boolean;
  /** The EVEX opmask field, and whether it names a destination rather than a mask. */
  aaa: number;
  /** EVEX zeroing-masking bit (`P2.7`, `{z}`). */
  zeroing: boolean;
  /** EVEX broadcast / rounding-control bit (`P2.4`, `EVEX.b`). */
  broadcast: boolean;
};

type VecForm = {
  map: number;
  opcode: number;
  pp: number;
  /** The W field: 0 it must be clear, 1 it must be set, -1 it does not matter. */
  w: number;
  mnemonic: string;
  opClass: string;
  layout: string;
  /** "any", "vex", or "evex": which encoding carries the form. */
  encoding: string;
  /** The vector length the form requires, or 0 for any. */
  ll: number;
  /** Element size in bytes (4 or 8) when EVEX embedded memory broadcast `{1toN}` is valid. */
  bcstElem?: 4 | 8;
  /** Explicit EVEX compressed-displacement `disp8*N` tuple scale override (e.g. Tuple1 Scalar 4/8 on compress/expand). */
  tupleDisp?: number;
  /** Minimum EVEX vector length in bits when 128-bit encoding is architecturally `#UD`. */
  minLl?: 256;
  /** True when the EVEX form architecturally forbids opmasking (`aaa !== 0` is `#UD`). */
  noMask?: boolean;
};

const VECTOR_FORMS: readonly VecForm[] = [
  // AVX2 three-operand integer forms.
  { map: 1, opcode: 0xdb, pp: 1, w: -1, mnemonic: "vpand", opClass: "avx_bitwise", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xdf, pp: 1, w: -1, mnemonic: "vpandn", opClass: "avx_bitwise", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xeb, pp: 1, w: -1, mnemonic: "vpor", opClass: "avx_bitwise", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xef, pp: 1, w: -1, mnemonic: "vpxor", opClass: "avx_bitwise", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x74, pp: 1, w: -1, mnemonic: "vpcmpeqb", opClass: "avx_cmp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x75, pp: 1, w: -1, mnemonic: "vpcmpeqw", opClass: "avx_cmp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x76, pp: 1, w: -1, mnemonic: "vpcmpeqd", opClass: "avx_cmp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x29, pp: 1, w: -1, mnemonic: "vpcmpeqq", opClass: "avx_cmp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x64, pp: 1, w: -1, mnemonic: "vpcmpgtb", opClass: "avx_cmp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x65, pp: 1, w: -1, mnemonic: "vpcmpgtw", opClass: "avx_cmp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x66, pp: 1, w: -1, mnemonic: "vpcmpgtd", opClass: "avx_cmp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x37, pp: 1, w: -1, mnemonic: "vpcmpgtq", opClass: "avx_cmp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfc, pp: 1, w: -1, mnemonic: "vpaddb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfd, pp: 1, w: -1, mnemonic: "vpaddw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfe, pp: 1, w: -1, mnemonic: "vpaddd", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd4, pp: 1, w: -1, mnemonic: "vpaddq", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf8, pp: 1, w: -1, mnemonic: "vpsubb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf9, pp: 1, w: -1, mnemonic: "vpsubw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfa, pp: 1, w: -1, mnemonic: "vpsubd", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfb, pp: 1, w: -1, mnemonic: "vpsubq", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xdc, pp: 1, w: -1, mnemonic: "vpaddusb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xdd, pp: 1, w: -1, mnemonic: "vpaddusw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd8, pp: 1, w: -1, mnemonic: "vpsubusb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd9, pp: 1, w: -1, mnemonic: "vpsubusw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xec, pp: 1, w: -1, mnemonic: "vpaddsb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xed, pp: 1, w: -1, mnemonic: "vpaddsw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe8, pp: 1, w: -1, mnemonic: "vpsubsb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe9, pp: 1, w: -1, mnemonic: "vpsubsw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xda, pp: 1, w: -1, mnemonic: "vpminub", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3a, pp: 1, w: -1, mnemonic: "vpminuw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3b, pp: 1, w: -1, mnemonic: "vpminud", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x38, pp: 1, w: -1, mnemonic: "vpminsb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xea, pp: 1, w: -1, mnemonic: "vpminsw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x39, pp: 1, w: -1, mnemonic: "vpminsd", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xde, pp: 1, w: -1, mnemonic: "vpmaxub", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3e, pp: 1, w: -1, mnemonic: "vpmaxuw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3f, pp: 1, w: -1, mnemonic: "vpmaxud", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3c, pp: 1, w: -1, mnemonic: "vpmaxsb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xee, pp: 1, w: -1, mnemonic: "vpmaxsw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3d, pp: 1, w: -1, mnemonic: "vpmaxsd", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd5, pp: 1, w: -1, mnemonic: "vpmullw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x40, pp: 1, w: -1, mnemonic: "vpmulld", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x41, pp: 1, w: -1, mnemonic: "vphminposuw", opClass: "avx_arith", layout: "vec2", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0xf4, pp: 1, w: -1, mnemonic: "vpmuludq", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf5, pp: 1, w: -1, mnemonic: "vpmaddwd", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf6, pp: 1, w: -1, mnemonic: "vpsadbw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe0, pp: 1, w: -1, mnemonic: "vpavgb", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe3, pp: 1, w: -1, mnemonic: "vpavgw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe4, pp: 1, w: -1, mnemonic: "vpmulhuw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe5, pp: 1, w: -1, mnemonic: "vpmulhw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x04, pp: 1, w: -1, mnemonic: "vpmaddubsw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x0b, pp: 1, w: -1, mnemonic: "vpmulhrsw", opClass: "avx_arith", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x1c, pp: 1, w: -1, mnemonic: "vpabsb", opClass: "avx_arith", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x1d, pp: 1, w: -1, mnemonic: "vpabsw", opClass: "avx_arith", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x1e, pp: 1, w: -1, mnemonic: "vpabsd", opClass: "avx_arith", layout: "vec2", encoding: "vex", ll: 0 },
  // AVX2 sign/zero-extending widening loads (`vpmovsx*`, `vpmovzx*`) and F16C conversions.
  { map: 2, opcode: 0x20, pp: 1, w: -1, mnemonic: "vpmovsxbw", opClass: "avx_cvt", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x21, pp: 1, w: -1, mnemonic: "vpmovsxbd", opClass: "avx_cvt", layout: "vec2_widen4", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x22, pp: 1, w: -1, mnemonic: "vpmovsxbq", opClass: "avx_cvt", layout: "vec2_widen8", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x23, pp: 1, w: -1, mnemonic: "vpmovsxwd", opClass: "avx_cvt", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x24, pp: 1, w: -1, mnemonic: "vpmovsxwq", opClass: "avx_cvt", layout: "vec2_widen4", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x25, pp: 1, w: -1, mnemonic: "vpmovsxdq", opClass: "avx_cvt", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x30, pp: 1, w: -1, mnemonic: "vpmovzxbw", opClass: "avx_cvt", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x31, pp: 1, w: -1, mnemonic: "vpmovzxbd", opClass: "avx_cvt", layout: "vec2_widen4", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x32, pp: 1, w: -1, mnemonic: "vpmovzxbq", opClass: "avx_cvt", layout: "vec2_widen8", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x33, pp: 1, w: -1, mnemonic: "vpmovzxwd", opClass: "avx_cvt", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x34, pp: 1, w: -1, mnemonic: "vpmovzxwq", opClass: "avx_cvt", layout: "vec2_widen4", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x35, pp: 1, w: -1, mnemonic: "vpmovzxdq", opClass: "avx_cvt", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x13, pp: 1, w: 0, mnemonic: "vcvtph2ps", opClass: "avx_cvt", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x1d, pp: 1, w: 0, mnemonic: "vcvtps2ph", opClass: "avx_cvt", layout: "vcvtps2ph", encoding: "vex", ll: 0 },
  // AVX2 shuffles, unpacks, packs, permutes, and insert.
  { map: 2, opcode: 0x00, pp: 1, w: -1, mnemonic: "vpshufb", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 1, w: -1, mnemonic: "vpshufd", opClass: "avx_shuffle", layout: "vec2imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 3, w: -1, mnemonic: "vpshuflw", opClass: "avx_shuffle", layout: "vec2imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 2, w: -1, mnemonic: "vpshufhw", opClass: "avx_shuffle", layout: "vec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x0f, pp: 1, w: -1, mnemonic: "vpalignr", opClass: "avx_shuffle", layout: "vec3imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x60, pp: 1, w: -1, mnemonic: "vpunpcklbw", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x61, pp: 1, w: -1, mnemonic: "vpunpcklwd", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x62, pp: 1, w: -1, mnemonic: "vpunpckldq", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6c, pp: 1, w: -1, mnemonic: "vpunpcklqdq", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x68, pp: 1, w: -1, mnemonic: "vpunpckhbw", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x69, pp: 1, w: -1, mnemonic: "vpunpckhwd", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6a, pp: 1, w: -1, mnemonic: "vpunpckhdq", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6d, pp: 1, w: -1, mnemonic: "vpunpckhqdq", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x63, pp: 1, w: -1, mnemonic: "vpacksswb", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x67, pp: 1, w: -1, mnemonic: "vpackuswb", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6b, pp: 1, w: -1, mnemonic: "vpackssdw", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x2b, pp: 1, w: -1, mnemonic: "vpackusdw", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x00, pp: 1, w: 1, mnemonic: "vpermq", opClass: "avx_shuffle", layout: "vec2imm", encoding: "vex", ll: 256 },
  { map: 2, opcode: 0x16, pp: 1, w: 0, mnemonic: "vpermps", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 256 },
  { map: 2, opcode: 0x36, pp: 1, w: 0, mnemonic: "vpermd", opClass: "avx_shuffle", layout: "vec3", encoding: "vex", ll: 256 },
  { map: 3, opcode: 0x0e, pp: 1, w: -1, mnemonic: "vpblendw", opClass: "avx_shuffle", layout: "vec3imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x4c, pp: 1, w: 0, mnemonic: "vpblendvb", opClass: "avx_shuffle", layout: "vec4_is4", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x46, pp: 1, w: 0, mnemonic: "vperm2i128", opClass: "avx_shuffle", layout: "vec3imm", encoding: "vex", ll: 256 },
  { map: 3, opcode: 0x38, pp: 1, w: 0, mnemonic: "vinserti128", opClass: "avx_shuffle", layout: "insert128", encoding: "vex", ll: 256 },
  // AVX2 shifts: immediate, xmm/m128 count, and variable per-lane shifts.
  { map: 1, opcode: 0x71, pp: 1, w: -1, mnemonic: "vpsrlw", opClass: "avx_shift", layout: "shiftimm_vex", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x72, pp: 1, w: -1, mnemonic: "vpsrld", opClass: "avx_shift", layout: "shiftimm_vex", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x73, pp: 1, w: -1, mnemonic: "vpsrldq", opClass: "avx_shift", layout: "shiftimm_vex", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd1, pp: 1, w: -1, mnemonic: "vpsrlw", opClass: "avx_shift", layout: "vec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd2, pp: 1, w: -1, mnemonic: "vpsrld", opClass: "avx_shift", layout: "vec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd3, pp: 1, w: -1, mnemonic: "vpsrlq", opClass: "avx_shift", layout: "vec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe1, pp: 1, w: -1, mnemonic: "vpsraw", opClass: "avx_shift", layout: "vec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe2, pp: 1, w: -1, mnemonic: "vpsrad", opClass: "avx_shift", layout: "vec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf1, pp: 1, w: -1, mnemonic: "vpsllw", opClass: "avx_shift", layout: "vec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf2, pp: 1, w: -1, mnemonic: "vpslld", opClass: "avx_shift", layout: "vec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf3, pp: 1, w: -1, mnemonic: "vpsllq", opClass: "avx_shift", layout: "vec3_cnt128", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x45, pp: 1, w: 0, mnemonic: "vpsrlvd", opClass: "avx_shift", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x45, pp: 1, w: 1, mnemonic: "vpsrlvq", opClass: "avx_shift", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x46, pp: 1, w: 0, mnemonic: "vpsravd", opClass: "avx_shift", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x47, pp: 1, w: 0, mnemonic: "vpsllvd", opClass: "avx_shift", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x47, pp: 1, w: 1, mnemonic: "vpsllvq", opClass: "avx_shift", layout: "vec3", encoding: "vex", ll: 0 },
  // AVX2 vector test.
  { map: 2, opcode: 0x17, pp: 1, w: 0, mnemonic: "vptest", opClass: "avx_cmp", layout: "vptest", encoding: "vex", ll: 0 },
  // AVX2 two-operand moves and bit extraction.
  { map: 1, opcode: 0xd7, pp: 1, w: -1, mnemonic: "vpmovmskb", opClass: "avx_bitmask", layout: "gprfromvec", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6e, pp: 1, w: 0, mnemonic: "vmovd", opClass: "avx_mov", layout: "vectogpr", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6e, pp: 1, w: 1, mnemonic: "vmovq", opClass: "avx_mov", layout: "vectogpr", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7e, pp: 1, w: 0, mnemonic: "vmovd", opClass: "avx_mov", layout: "gprdstvecsrc", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7e, pp: 1, w: 1, mnemonic: "vmovq", opClass: "avx_mov", layout: "gprdstvecsrc", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 1, w: -1, mnemonic: "vmovdqa", opClass: "avx_mov", layout: "movload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 1, w: -1, mnemonic: "vmovdqa", opClass: "avx_mov", layout: "movstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 2, w: -1, mnemonic: "vmovdqu", opClass: "avx_mov", layout: "movload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 2, w: -1, mnemonic: "vmovdqu", opClass: "avx_mov", layout: "movstore", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x78, pp: 1, w: 0, mnemonic: "vpbroadcastb", opClass: "avx_broadcast", layout: "bcast8", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x79, pp: 1, w: 0, mnemonic: "vpbroadcastw", opClass: "avx_broadcast", layout: "bcast16", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x58, pp: 1, w: 0, mnemonic: "vpbroadcastd", opClass: "avx_broadcast", layout: "bcast32", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x59, pp: 1, w: 0, mnemonic: "vpbroadcastq", opClass: "avx_broadcast", layout: "bcast64", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x5a, pp: 1, w: 0, mnemonic: "vbroadcasti128", opClass: "avx_broadcast", layout: "bcast128", encoding: "vex", ll: 256 },
  { map: 3, opcode: 0x39, pp: 1, w: 0, mnemonic: "vextracti128", opClass: "avx_extract", layout: "extract", encoding: "vex", ll: 256 },
  { map: 3, opcode: 0x16, pp: 1, w: 0, mnemonic: "vpextrd", opClass: "avx_extract", layout: "vpextr_gpr", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x16, pp: 1, w: 1, mnemonic: "vpextrq", opClass: "avx_extract", layout: "vpextr_gpr", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x22, pp: 1, w: 0, mnemonic: "vpinsrd", opClass: "avx_shuffle", layout: "vpinsr_gpr", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x22, pp: 1, w: 1, mnemonic: "vpinsrq", opClass: "avx_shuffle", layout: "vpinsr_gpr", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x77, pp: 0, w: 0, mnemonic: "vzeroupper", opClass: "avx_vzero", layout: "vzero", encoding: "vex", ll: 128 },
  // VEX-128 hardware crypto: AVX+AES (`vaes*`) and AVX+PCLMULQDQ (`vpclmulqdq`).
  // Restricted to `ll: 128` because 256-bit VEX forms require separate VAES/VPCLMULQDQ CPUID bits.
  { map: 2, opcode: 0xdb, pp: 1, w: -1, mnemonic: "vaesimc", opClass: "crypto", layout: "vec2", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xdc, pp: 1, w: -1, mnemonic: "vaesenc", opClass: "crypto", layout: "vec3", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xdd, pp: 1, w: -1, mnemonic: "vaesenclast", opClass: "crypto", layout: "vec3", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xde, pp: 1, w: -1, mnemonic: "vaesdec", opClass: "crypto", layout: "vec3", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xdf, pp: 1, w: -1, mnemonic: "vaesdeclast", opClass: "crypto", layout: "vec3", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0xdf, pp: 1, w: -1, mnemonic: "vaeskeygenassist", opClass: "crypto", layout: "vec2imm", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x44, pp: 1, w: -1, mnemonic: "vpclmulqdq", opClass: "crypto", layout: "vec3imm", encoding: "vex", ll: 128 },
  // AVX / AVX2 floating-point, scalar, shuffle, broadcast, and FMA3 forms (VEX-encoded; refused by integer profiles).
  { map: 1, opcode: 0x10, pp: 0, w: -1, mnemonic: "vmovups", opClass: "avx_fp", layout: "movload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x11, pp: 0, w: -1, mnemonic: "vmovups", opClass: "avx_fp", layout: "movstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x10, pp: 1, w: -1, mnemonic: "vmovupd", opClass: "avx_fp", layout: "movload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x11, pp: 1, w: -1, mnemonic: "vmovupd", opClass: "avx_fp", layout: "movstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x10, pp: 2, w: -1, mnemonic: "vmovss", opClass: "avx_fp", layout: "vmov_scalar_load4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x11, pp: 2, w: -1, mnemonic: "vmovss", opClass: "avx_fp", layout: "vmov_scalar_store4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x10, pp: 3, w: -1, mnemonic: "vmovsd", opClass: "avx_fp", layout: "vmov_scalar_load8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x11, pp: 3, w: -1, mnemonic: "vmovsd", opClass: "avx_fp", layout: "vmov_scalar_store8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x28, pp: 0, w: -1, mnemonic: "vmovaps", opClass: "avx_fp", layout: "movload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x29, pp: 0, w: -1, mnemonic: "vmovaps", opClass: "avx_fp", layout: "movstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x28, pp: 1, w: -1, mnemonic: "vmovapd", opClass: "avx_fp", layout: "movload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x29, pp: 1, w: -1, mnemonic: "vmovapd", opClass: "avx_fp", layout: "movstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x12, pp: 2, w: -1, mnemonic: "vmovsldup", opClass: "avx_fp", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x12, pp: 3, w: -1, mnemonic: "vmovddup", opClass: "avx_fp", layout: "vec2_ddup", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x16, pp: 2, w: -1, mnemonic: "vmovshdup", opClass: "avx_fp", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7e, pp: 2, w: -1, mnemonic: "vmovq", opClass: "avx_mov", layout: "vmovq_load", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0xd6, pp: 1, w: -1, mnemonic: "vmovq", opClass: "avx_mov", layout: "vmovq_store", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x14, pp: 0, w: -1, mnemonic: "vunpcklps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x14, pp: 1, w: -1, mnemonic: "vunpcklpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x15, pp: 0, w: -1, mnemonic: "vunpckhps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x15, pp: 1, w: -1, mnemonic: "vunpckhpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x2e, pp: 0, w: -1, mnemonic: "vucomiss", opClass: "avx_fp", layout: "vcomi4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2e, pp: 1, w: -1, mnemonic: "vucomisd", opClass: "avx_fp", layout: "vcomi8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2f, pp: 0, w: -1, mnemonic: "vcomiss", opClass: "avx_fp", layout: "vcomi4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2f, pp: 1, w: -1, mnemonic: "vcomisd", opClass: "avx_fp", layout: "vcomi8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x50, pp: 0, w: -1, mnemonic: "vmovmskps", opClass: "avx_bitmask", layout: "gprfromvec", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x50, pp: 1, w: -1, mnemonic: "vmovmskpd", opClass: "avx_bitmask", layout: "gprfromvec", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x51, pp: 0, w: -1, mnemonic: "vsqrtps", opClass: "avx_fp", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x51, pp: 1, w: -1, mnemonic: "vsqrtpd", opClass: "avx_fp", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x51, pp: 2, w: -1, mnemonic: "vsqrtss", opClass: "avx_fp", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x51, pp: 3, w: -1, mnemonic: "vsqrtsd", opClass: "avx_fp", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x54, pp: 0, w: -1, mnemonic: "vandps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x54, pp: 1, w: -1, mnemonic: "vandpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x55, pp: 0, w: -1, mnemonic: "vandnps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x55, pp: 1, w: -1, mnemonic: "vandnpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x56, pp: 0, w: -1, mnemonic: "vorps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x56, pp: 1, w: -1, mnemonic: "vorpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x57, pp: 0, w: -1, mnemonic: "vxorps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x57, pp: 1, w: -1, mnemonic: "vxorpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x58, pp: 0, w: -1, mnemonic: "vaddps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x58, pp: 1, w: -1, mnemonic: "vaddpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x58, pp: 2, w: -1, mnemonic: "vaddss", opClass: "avx_fp", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x58, pp: 3, w: -1, mnemonic: "vaddsd", opClass: "avx_fp", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x59, pp: 0, w: -1, mnemonic: "vmulps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x59, pp: 1, w: -1, mnemonic: "vmulpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x59, pp: 2, w: -1, mnemonic: "vmulss", opClass: "avx_fp", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x59, pp: 3, w: -1, mnemonic: "vmulsd", opClass: "avx_fp", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5c, pp: 0, w: -1, mnemonic: "vsubps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5c, pp: 1, w: -1, mnemonic: "vsubpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5c, pp: 2, w: -1, mnemonic: "vsubss", opClass: "avx_fp", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5c, pp: 3, w: -1, mnemonic: "vsubsd", opClass: "avx_fp", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5d, pp: 0, w: -1, mnemonic: "vminps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5d, pp: 1, w: -1, mnemonic: "vminpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5d, pp: 2, w: -1, mnemonic: "vminss", opClass: "avx_fp", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5d, pp: 3, w: -1, mnemonic: "vminsd", opClass: "avx_fp", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5e, pp: 0, w: -1, mnemonic: "vdivps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5e, pp: 1, w: -1, mnemonic: "vdivpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5e, pp: 2, w: -1, mnemonic: "vdivss", opClass: "avx_fp", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5e, pp: 3, w: -1, mnemonic: "vdivsd", opClass: "avx_fp", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5f, pp: 0, w: -1, mnemonic: "vmaxps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5f, pp: 1, w: -1, mnemonic: "vmaxpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5f, pp: 2, w: -1, mnemonic: "vmaxss", opClass: "avx_fp", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5f, pp: 3, w: -1, mnemonic: "vmaxsd", opClass: "avx_fp", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2a, pp: 2, w: -1, mnemonic: "vcvtsi2ss", opClass: "avx_fp", layout: "vcvt_si2fp", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2a, pp: 3, w: -1, mnemonic: "vcvtsi2sd", opClass: "avx_fp", layout: "vcvt_si2fp", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2c, pp: 2, w: -1, mnemonic: "vcvttss2si", opClass: "avx_fp", layout: "vcvt_fp2si4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2c, pp: 3, w: -1, mnemonic: "vcvttsd2si", opClass: "avx_fp", layout: "vcvt_fp2si8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2d, pp: 2, w: -1, mnemonic: "vcvtss2si", opClass: "avx_fp", layout: "vcvt_fp2si4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x2d, pp: 3, w: -1, mnemonic: "vcvtsd2si", opClass: "avx_fp", layout: "vcvt_fp2si8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5a, pp: 0, w: -1, mnemonic: "vcvtps2pd", opClass: "avx_fp", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5a, pp: 1, w: -1, mnemonic: "vcvtpd2ps", opClass: "avx_fp", layout: "vec2_narrow", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5a, pp: 2, w: -1, mnemonic: "vcvtss2sd", opClass: "avx_fp", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5a, pp: 3, w: -1, mnemonic: "vcvtsd2ss", opClass: "avx_fp", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x5b, pp: 0, w: -1, mnemonic: "vcvtdq2ps", opClass: "avx_fp", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5b, pp: 1, w: -1, mnemonic: "vcvtps2dq", opClass: "avx_fp", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5b, pp: 2, w: -1, mnemonic: "vcvttps2dq", opClass: "avx_fp", layout: "vec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe6, pp: 1, w: -1, mnemonic: "vcvttpd2dq", opClass: "avx_fp", layout: "vec2_narrow", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe6, pp: 2, w: -1, mnemonic: "vcvtdq2pd", opClass: "avx_fp", layout: "vec2_widen", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe6, pp: 3, w: -1, mnemonic: "vcvtpd2dq", opClass: "avx_fp", layout: "vec2_narrow", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xc2, pp: 0, w: -1, mnemonic: "vcmpps", opClass: "avx_fp", layout: "vec3imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xc2, pp: 1, w: -1, mnemonic: "vcmppd", opClass: "avx_fp", layout: "vec3imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xc2, pp: 2, w: -1, mnemonic: "vcmpss", opClass: "avx_fp", layout: "vec3imm_s4", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0xc2, pp: 3, w: -1, mnemonic: "vcmpsd", opClass: "avx_fp", layout: "vec3imm_s8", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0xc6, pp: 0, w: -1, mnemonic: "vshufps", opClass: "avx_fp", layout: "vec3imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xc6, pp: 1, w: -1, mnemonic: "vshufpd", opClass: "avx_fp", layout: "vec3imm", encoding: "vex", ll: 0 },
  // AVX2 FP broadcast, shuffle, blend, round, permute, insert/extract.
  { map: 2, opcode: 0x18, pp: 1, w: 0, mnemonic: "vbroadcastss", opClass: "avx_fp", layout: "bcast32", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x19, pp: 1, w: 0, mnemonic: "vbroadcastsd", opClass: "avx_fp", layout: "bcast64", encoding: "vex", ll: 256 },
  { map: 2, opcode: 0x1a, pp: 1, w: 0, mnemonic: "vbroadcastf128", opClass: "avx_fp", layout: "bcast128", encoding: "vex", ll: 256 },
  { map: 2, opcode: 0x0c, pp: 1, w: 0, mnemonic: "vpermilps", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x0d, pp: 1, w: 0, mnemonic: "vpermilpd", opClass: "avx_fp", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x04, pp: 1, w: 0, mnemonic: "vpermilps", opClass: "avx_fp", layout: "vec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x05, pp: 1, w: 0, mnemonic: "vpermilpd", opClass: "avx_fp", layout: "vec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x01, pp: 1, w: 1, mnemonic: "vpermpd", opClass: "avx_fp", layout: "vec2imm", encoding: "vex", ll: 256 },
  { map: 3, opcode: 0x06, pp: 1, w: 0, mnemonic: "vperm2f128", opClass: "avx_fp", layout: "vec3imm", encoding: "vex", ll: 256 },
  { map: 3, opcode: 0x18, pp: 1, w: 0, mnemonic: "vinsertf128", opClass: "avx_fp", layout: "insert128", encoding: "vex", ll: 256 },
  { map: 3, opcode: 0x19, pp: 1, w: 0, mnemonic: "vextractf128", opClass: "avx_fp", layout: "extract", encoding: "vex", ll: 256 },
  { map: 3, opcode: 0x02, pp: 1, w: 0, mnemonic: "vpblendd", opClass: "avx_fp", layout: "vec3imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x0c, pp: 1, w: 0, mnemonic: "vblendps", opClass: "avx_fp", layout: "vec3imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x0d, pp: 1, w: 0, mnemonic: "vblendpd", opClass: "avx_fp", layout: "vec3imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x4a, pp: 1, w: 0, mnemonic: "vblendvps", opClass: "avx_fp", layout: "vec4_is4", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x4b, pp: 1, w: 0, mnemonic: "vblendvpd", opClass: "avx_fp", layout: "vec4_is4", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x08, pp: 1, w: 0, mnemonic: "vroundps", opClass: "avx_fp", layout: "vec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x09, pp: 1, w: 0, mnemonic: "vroundpd", opClass: "avx_fp", layout: "vec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x0a, pp: 1, w: 0, mnemonic: "vroundss", opClass: "avx_fp", layout: "vec3imm_s4", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x0b, pp: 1, w: 0, mnemonic: "vroundsd", opClass: "avx_fp", layout: "vec3imm_s8", encoding: "vex", ll: 128 },
  // FMA3 (x86-64-v3) packed and scalar fused multiply-add/subtract.
  { map: 2, opcode: 0x98, pp: 1, w: 0, mnemonic: "vfmadd132ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x98, pp: 1, w: 1, mnemonic: "vfmadd132pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x99, pp: 1, w: 0, mnemonic: "vfmadd132ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0x99, pp: 1, w: 1, mnemonic: "vfmadd132sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xa8, pp: 1, w: 0, mnemonic: "vfmadd213ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xa8, pp: 1, w: 1, mnemonic: "vfmadd213pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xa9, pp: 1, w: 0, mnemonic: "vfmadd213ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xa9, pp: 1, w: 1, mnemonic: "vfmadd213sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xb8, pp: 1, w: 0, mnemonic: "vfmadd231ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xb8, pp: 1, w: 1, mnemonic: "vfmadd231pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xb9, pp: 1, w: 0, mnemonic: "vfmadd231ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xb9, pp: 1, w: 1, mnemonic: "vfmadd231sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0x9a, pp: 1, w: 0, mnemonic: "vfmsub132ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9a, pp: 1, w: 1, mnemonic: "vfmsub132pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9b, pp: 1, w: 0, mnemonic: "vfmsub132ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0x9b, pp: 1, w: 1, mnemonic: "vfmsub132sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xaa, pp: 1, w: 0, mnemonic: "vfmsub213ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xaa, pp: 1, w: 1, mnemonic: "vfmsub213pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xab, pp: 1, w: 0, mnemonic: "vfmsub213ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xab, pp: 1, w: 1, mnemonic: "vfmsub213sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xba, pp: 1, w: 0, mnemonic: "vfmsub231ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xba, pp: 1, w: 1, mnemonic: "vfmsub231pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbb, pp: 1, w: 0, mnemonic: "vfmsub231ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xbb, pp: 1, w: 1, mnemonic: "vfmsub231sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0x9c, pp: 1, w: 0, mnemonic: "vfnmadd132ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9c, pp: 1, w: 1, mnemonic: "vfnmadd132pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9d, pp: 1, w: 0, mnemonic: "vfnmadd132ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0x9d, pp: 1, w: 1, mnemonic: "vfnmadd132sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xac, pp: 1, w: 0, mnemonic: "vfnmadd213ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xac, pp: 1, w: 1, mnemonic: "vfnmadd213pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xad, pp: 1, w: 0, mnemonic: "vfnmadd213ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xad, pp: 1, w: 1, mnemonic: "vfnmadd213sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xbc, pp: 1, w: 0, mnemonic: "vfnmadd231ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbc, pp: 1, w: 1, mnemonic: "vfnmadd231pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbd, pp: 1, w: 0, mnemonic: "vfnmadd231ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xbd, pp: 1, w: 1, mnemonic: "vfnmadd231sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0x9e, pp: 1, w: 0, mnemonic: "vfnmsub132ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9e, pp: 1, w: 1, mnemonic: "vfnmsub132pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9f, pp: 1, w: 0, mnemonic: "vfnmsub132ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0x9f, pp: 1, w: 1, mnemonic: "vfnmsub132sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xae, pp: 1, w: 0, mnemonic: "vfnmsub213ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xae, pp: 1, w: 1, mnemonic: "vfnmsub213pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xaf, pp: 1, w: 0, mnemonic: "vfnmsub213ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xaf, pp: 1, w: 1, mnemonic: "vfnmsub213sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xbe, pp: 1, w: 0, mnemonic: "vfnmsub231ps", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbe, pp: 1, w: 1, mnemonic: "vfnmsub231pd", opClass: "avx_fma", layout: "vec3_acc", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbf, pp: 1, w: 0, mnemonic: "vfnmsub231ss", opClass: "avx_fma", layout: "vec3_s4", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xbf, pp: 1, w: 1, mnemonic: "vfnmsub231sd", opClass: "avx_fma", layout: "vec3_s8", encoding: "vex", ll: 128 },
  // BMI2 additional x86-64-v3 integer forms.
  { map: 2, opcode: 0xf5, pp: 2, w: -1, mnemonic: "pext", opClass: "bmi", layout: "bmi_andn", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xf5, pp: 3, w: -1, mnemonic: "pdep", opClass: "bmi", layout: "bmi_andn", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xf7, pp: 2, w: -1, mnemonic: "sarx", opClass: "bmi", layout: "bmi", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xf7, pp: 3, w: -1, mnemonic: "shrx", opClass: "bmi", layout: "bmi", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xf6, pp: 3, w: -1, mnemonic: "mulx", opClass: "bmi", layout: "bmi_mulx", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0xf0, pp: 3, w: -1, mnemonic: "rorx", opClass: "bmi", layout: "bmi_rorx", encoding: "vex", ll: 128 },
  // BMI integer forms: the destination is reg, the first source is r/m, the index vvvv.
  { map: 2, opcode: 0xf2, pp: 0, w: -1, mnemonic: "andn", opClass: "bmi", layout: "bmi_andn", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xf5, pp: 0, w: -1, mnemonic: "bzhi", opClass: "bmi", layout: "bmi", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xf7, pp: 0, w: -1, mnemonic: "bextr", opClass: "bmi", layout: "bmi", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xf7, pp: 1, w: -1, mnemonic: "shlx", opClass: "bmi", layout: "bmi", encoding: "vex", ll: 128 },
  { map: 2, opcode: 0xf3, pp: 0, w: -1, mnemonic: "blsr", opClass: "bmi", layout: "bmi_unary", encoding: "vex", ll: 128 },
  // AVX-512 mask register forms (VEX-encoded).
  { map: 1, opcode: 0x90, pp: 0, w: 1, mnemonic: "kmovq", opClass: "kmask", layout: "kmov_kk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x91, pp: 0, w: 1, mnemonic: "kmovq", opClass: "kmask", layout: "kmov_mk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x92, pp: 3, w: 1, mnemonic: "kmovq", opClass: "kmask", layout: "kmov_kr", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x93, pp: 3, w: 1, mnemonic: "kmovq", opClass: "kmask", layout: "kmov_rk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x90, pp: 1, w: 1, mnemonic: "kmovd", opClass: "kmask", layout: "kmov_kk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x91, pp: 1, w: 1, mnemonic: "kmovd", opClass: "kmask", layout: "kmov_mk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x92, pp: 3, w: 0, mnemonic: "kmovd", opClass: "kmask", layout: "kmov_kr", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x93, pp: 3, w: 0, mnemonic: "kmovd", opClass: "kmask", layout: "kmov_rk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x90, pp: 0, w: 0, mnemonic: "kmovw", opClass: "kmask", layout: "kmov_kk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x91, pp: 0, w: 0, mnemonic: "kmovw", opClass: "kmask", layout: "kmov_mk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x92, pp: 0, w: 0, mnemonic: "kmovw", opClass: "kmask", layout: "kmov_kr", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x93, pp: 0, w: 0, mnemonic: "kmovw", opClass: "kmask", layout: "kmov_rk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x90, pp: 1, w: 0, mnemonic: "kmovb", opClass: "kmask", layout: "kmov_kk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x91, pp: 1, w: 0, mnemonic: "kmovb", opClass: "kmask", layout: "kmov_mk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x92, pp: 1, w: 0, mnemonic: "kmovb", opClass: "kmask", layout: "kmov_kr", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x93, pp: 1, w: 0, mnemonic: "kmovb", opClass: "kmask", layout: "kmov_rk", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x98, pp: 0, w: 1, mnemonic: "kortestq", opClass: "kmask", layout: "kortest", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x98, pp: 1, w: 1, mnemonic: "kortestd", opClass: "kmask", layout: "kortest", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x98, pp: 0, w: 0, mnemonic: "kortestw", opClass: "kmask", layout: "kortest", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x98, pp: 1, w: 0, mnemonic: "kortestb", opClass: "kmask", layout: "kortest", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x45, pp: 0, w: 1, mnemonic: "korq", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x45, pp: 1, w: 1, mnemonic: "kord", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x45, pp: 0, w: 0, mnemonic: "korw", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x45, pp: 1, w: 0, mnemonic: "korb", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x41, pp: 0, w: 1, mnemonic: "kandq", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x41, pp: 1, w: 1, mnemonic: "kandd", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x41, pp: 0, w: 0, mnemonic: "kandw", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x41, pp: 1, w: 0, mnemonic: "kandb", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x42, pp: 0, w: 1, mnemonic: "kandnq", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x42, pp: 1, w: 1, mnemonic: "kandnd", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x42, pp: 0, w: 0, mnemonic: "kandnw", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x42, pp: 1, w: 0, mnemonic: "kandnb", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x46, pp: 0, w: 1, mnemonic: "kxnorq", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x46, pp: 1, w: 1, mnemonic: "kxnord", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x46, pp: 0, w: 0, mnemonic: "kxnorw", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x46, pp: 1, w: 0, mnemonic: "kxnorb", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x47, pp: 0, w: 1, mnemonic: "kxorq", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x47, pp: 1, w: 1, mnemonic: "kxord", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x47, pp: 0, w: 0, mnemonic: "kxorw", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x47, pp: 1, w: 0, mnemonic: "kxorb", opClass: "kmask", layout: "kbin", encoding: "vex", ll: 256 },
  { map: 1, opcode: 0x44, pp: 0, w: 1, mnemonic: "knotq", opClass: "kmask", layout: "kunary", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x44, pp: 1, w: 1, mnemonic: "knotd", opClass: "kmask", layout: "kunary", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x44, pp: 0, w: 0, mnemonic: "knotw", opClass: "kmask", layout: "kunary", encoding: "vex", ll: 128 },
  { map: 1, opcode: 0x44, pp: 1, w: 0, mnemonic: "knotb", opClass: "kmask", layout: "kunary", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x33, pp: 1, w: 1, mnemonic: "kshiftlq", opClass: "kmask", layout: "kshift", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x31, pp: 1, w: 1, mnemonic: "kshiftrq", opClass: "kmask", layout: "kshift", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x33, pp: 1, w: 0, mnemonic: "kshiftld", opClass: "kmask", layout: "kshift", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x31, pp: 1, w: 0, mnemonic: "kshiftrd", opClass: "kmask", layout: "kshift", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x32, pp: 1, w: 1, mnemonic: "kshiftlw", opClass: "kmask", layout: "kshift", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x30, pp: 1, w: 1, mnemonic: "kshiftrw", opClass: "kmask", layout: "kshift", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x32, pp: 1, w: 0, mnemonic: "kshiftlb", opClass: "kmask", layout: "kshift", encoding: "vex", ll: 128 },
  { map: 3, opcode: 0x30, pp: 1, w: 0, mnemonic: "kshiftrb", opClass: "kmask", layout: "kshift", encoding: "vex", ll: 128 },
  // AVX-512F/BW/DQ/VL integer, shuffle, broadcast, move, compare, VBMI, VPOPCNTDQ, BITALG, VNNI, and FP forms (EVEX-encoded).
  { map: 1, opcode: 0xdb, pp: 1, w: 0, mnemonic: "vpandd", opClass: "evex_bitwise", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xdf, pp: 1, w: 0, mnemonic: "vpandnd", opClass: "evex_bitwise", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xeb, pp: 1, w: 0, mnemonic: "vpord", opClass: "evex_bitwise", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xef, pp: 1, w: 0, mnemonic: "vpxord", opClass: "evex_bitwise", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xdb, pp: 1, w: 1, mnemonic: "vpandq", opClass: "evex_bitwise", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xdf, pp: 1, w: 1, mnemonic: "vpandnq", opClass: "evex_bitwise", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xeb, pp: 1, w: 1, mnemonic: "vporq", opClass: "evex_bitwise", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xef, pp: 1, w: 1, mnemonic: "vpxorq", opClass: "evex_bitwise", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 3, opcode: 0x25, pp: 1, w: 0, mnemonic: "vpternlogd", opClass: "evex_bitwise", layout: "vec3imm_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 3, opcode: 0x25, pp: 1, w: 1, mnemonic: "vpternlogq", opClass: "evex_bitwise", layout: "vec3imm_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xfc, pp: 1, w: 0, mnemonic: "vpaddb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xfd, pp: 1, w: -1, mnemonic: "vpaddw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xfe, pp: 1, w: 0, mnemonic: "vpaddd", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xd4, pp: 1, w: 1, mnemonic: "vpaddq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xf8, pp: 1, w: 0, mnemonic: "vpsubb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xf9, pp: 1, w: -1, mnemonic: "vpsubw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xfa, pp: 1, w: 0, mnemonic: "vpsubd", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xfb, pp: 1, w: 1, mnemonic: "vpsubq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xec, pp: 1, w: -1, mnemonic: "vpaddsb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xed, pp: 1, w: -1, mnemonic: "vpaddsw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xdc, pp: 1, w: -1, mnemonic: "vpaddusb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xdd, pp: 1, w: -1, mnemonic: "vpaddusw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xe8, pp: 1, w: -1, mnemonic: "vpsubsb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xe9, pp: 1, w: -1, mnemonic: "vpsubsw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xd8, pp: 1, w: -1, mnemonic: "vpsubusb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xd9, pp: 1, w: -1, mnemonic: "vpsubusw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xda, pp: 1, w: 0, mnemonic: "vpminub", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3a, pp: 1, w: -1, mnemonic: "vpminuw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3b, pp: 1, w: 0, mnemonic: "vpminud", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x3b, pp: 1, w: 1, mnemonic: "vpminuq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x38, pp: 1, w: -1, mnemonic: "vpminsb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xea, pp: 1, w: -1, mnemonic: "vpminsw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x39, pp: 1, w: 0, mnemonic: "vpminsd", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x39, pp: 1, w: 1, mnemonic: "vpminsq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xde, pp: 1, w: 0, mnemonic: "vpmaxub", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3e, pp: 1, w: -1, mnemonic: "vpmaxuw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3f, pp: 1, w: 0, mnemonic: "vpmaxud", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x3f, pp: 1, w: 1, mnemonic: "vpmaxuq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x3c, pp: 1, w: -1, mnemonic: "vpmaxsb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xee, pp: 1, w: -1, mnemonic: "vpmaxsw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3d, pp: 1, w: 0, mnemonic: "vpmaxsd", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x3d, pp: 1, w: 1, mnemonic: "vpmaxsq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x1c, pp: 1, w: -1, mnemonic: "vpabsb", opClass: "evex_arith", layout: "movload", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x1d, pp: 1, w: -1, mnemonic: "vpabsw", opClass: "evex_arith", layout: "movload", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x1e, pp: 1, w: 0, mnemonic: "vpabsd", opClass: "evex_arith", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x1f, pp: 1, w: 1, mnemonic: "vpabsq", opClass: "evex_arith", layout: "movload", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xd5, pp: 1, w: -1, mnemonic: "vpmullw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x40, pp: 1, w: 0, mnemonic: "vpmulld", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x40, pp: 1, w: 1, mnemonic: "vpmullq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xf4, pp: 1, w: 1, mnemonic: "vpmuludq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x28, pp: 1, w: 1, mnemonic: "vpmuldq", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xf5, pp: 1, w: -1, mnemonic: "vpmaddwd", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x04, pp: 1, w: -1, mnemonic: "vpmaddubsw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xf6, pp: 1, w: -1, mnemonic: "vpsadbw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0, noMask: true },
  { map: 1, opcode: 0xe0, pp: 1, w: -1, mnemonic: "vpavgb", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xe3, pp: 1, w: -1, mnemonic: "vpavgw", opClass: "evex_arith", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x71, pp: 1, w: -1, mnemonic: "vpsrlw", opClass: "evex_shift", layout: "shiftimm_evex", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x72, pp: 1, w: -1, mnemonic: "vpsrld", opClass: "evex_shift", layout: "shiftimm_evex", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x73, pp: 1, w: -1, mnemonic: "vpsrldq", opClass: "evex_shift", layout: "shiftimm_evex", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x10, pp: 1, w: 1, mnemonic: "vpsrlvw", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x11, pp: 1, w: 1, mnemonic: "vpsravw", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x12, pp: 1, w: 1, mnemonic: "vpsllvw", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x45, pp: 1, w: 0, mnemonic: "vpsrlvd", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x45, pp: 1, w: 1, mnemonic: "vpsrlvq", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x46, pp: 1, w: 0, mnemonic: "vpsravd", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x46, pp: 1, w: 1, mnemonic: "vpsravq", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x47, pp: 1, w: 0, mnemonic: "vpsllvd", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x47, pp: 1, w: 1, mnemonic: "vpsllvq", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x14, pp: 1, w: 0, mnemonic: "vprorvd", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x14, pp: 1, w: 1, mnemonic: "vprorvq", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x15, pp: 1, w: 0, mnemonic: "vprolvd", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x15, pp: 1, w: 1, mnemonic: "vprolvq", opClass: "evex_shift", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x00, pp: 1, w: 0, mnemonic: "vpshufb", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 1, w: 0, mnemonic: "vpshufd", opClass: "evex_shuffle", layout: "vec2imm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x70, pp: 3, w: -1, mnemonic: "vpshuflw", opClass: "evex_shuffle", layout: "vec2imm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 2, w: -1, mnemonic: "vpshufhw", opClass: "evex_shuffle", layout: "vec2imm", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x0f, pp: 1, w: -1, mnemonic: "vpalignr", opClass: "evex_shuffle", layout: "vec3imm", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x03, pp: 1, w: 0, mnemonic: "valignd", opClass: "evex_shuffle", layout: "vec3imm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 3, opcode: 0x03, pp: 1, w: 1, mnemonic: "valignq", opClass: "evex_shuffle", layout: "vec3imm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x66, pp: 1, w: 0, mnemonic: "vpblendmb", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x66, pp: 1, w: 1, mnemonic: "vpblendmw", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x64, pp: 1, w: 0, mnemonic: "vpblendmd", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x64, pp: 1, w: 1, mnemonic: "vpblendmq", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x65, pp: 1, w: 0, mnemonic: "vblendmps", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x65, pp: 1, w: 1, mnemonic: "vblendmpd", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xc6, pp: 0, w: 0, mnemonic: "vshufps", opClass: "evex_shuffle", layout: "vec3imm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xc6, pp: 1, w: 1, mnemonic: "vshufpd", opClass: "evex_shuffle", layout: "vec3imm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x60, pp: 1, w: -1, mnemonic: "vpunpcklbw", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x68, pp: 1, w: -1, mnemonic: "vpunpckhbw", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x61, pp: 1, w: -1, mnemonic: "vpunpcklwd", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x69, pp: 1, w: -1, mnemonic: "vpunpckhwd", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x62, pp: 1, w: 0, mnemonic: "vpunpckldq", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x6a, pp: 1, w: 0, mnemonic: "vpunpckhdq", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x6c, pp: 1, w: 1, mnemonic: "vpunpcklqdq", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x6d, pp: 1, w: 1, mnemonic: "vpunpckhqdq", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x14, pp: 0, w: 0, mnemonic: "vunpcklps", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x15, pp: 0, w: 0, mnemonic: "vunpckhps", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x14, pp: 1, w: 1, mnemonic: "vunpcklpd", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x15, pp: 1, w: 1, mnemonic: "vunpckhpd", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x36, pp: 1, w: 0, mnemonic: "vpermd", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4, minLl: 256 },
  { map: 2, opcode: 0x16, pp: 1, w: 0, mnemonic: "vpermps", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4, minLl: 256 },
  { map: 2, opcode: 0x36, pp: 1, w: 1, mnemonic: "vpermq", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8, minLl: 256 },
  { map: 2, opcode: 0x16, pp: 1, w: 1, mnemonic: "vpermpd", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8, minLl: 256 },
  { map: 3, opcode: 0x00, pp: 1, w: 1, mnemonic: "vpermq", opClass: "evex_shuffle", layout: "vec2imm", encoding: "evex", ll: 0, bcstElem: 8, minLl: 256 },
  { map: 3, opcode: 0x01, pp: 1, w: 1, mnemonic: "vpermpd", opClass: "evex_shuffle", layout: "vec2imm", encoding: "evex", ll: 0, bcstElem: 8, minLl: 256 },
  { map: 2, opcode: 0x8d, pp: 1, w: 1, mnemonic: "vpermw", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x75, pp: 1, w: 1, mnemonic: "vpermi2w", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x76, pp: 1, w: 0, mnemonic: "vpermi2d", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x76, pp: 1, w: 1, mnemonic: "vpermi2q", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x77, pp: 1, w: 0, mnemonic: "vpermi2ps", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x77, pp: 1, w: 1, mnemonic: "vpermi2pd", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x7d, pp: 1, w: 1, mnemonic: "vpermt2w", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7e, pp: 1, w: 0, mnemonic: "vpermt2d", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x7e, pp: 1, w: 1, mnemonic: "vpermt2q", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x7f, pp: 1, w: 0, mnemonic: "vpermt2ps", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x7f, pp: 1, w: 1, mnemonic: "vpermt2pd", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  // AVX-512 VBMI (`+vbmi`), VPOPCNTDQ (`+vpopcntdq`), and BITALG (`+bitalg`) forms.
  { map: 2, opcode: 0x8d, pp: 1, w: 0, mnemonic: "vpermb", opClass: "evex_shuffle", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x75, pp: 1, w: 0, mnemonic: "vpermi2b", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7d, pp: 1, w: 0, mnemonic: "vpermt2b", opClass: "evex_shuffle", layout: "vec3_acc", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x55, pp: 1, w: 0, mnemonic: "vpopcntd", opClass: "evex_arith", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x55, pp: 1, w: 1, mnemonic: "vpopcntq", opClass: "evex_arith", layout: "movload", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x54, pp: 1, w: 0, mnemonic: "vpopcntb", opClass: "evex_arith", layout: "movload", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x54, pp: 1, w: 1, mnemonic: "vpopcntw", opClass: "evex_arith", layout: "movload", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x8f, pp: 1, w: 0, mnemonic: "vpshufbitqmb", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  // EVEX broadcasts & moves / compress / expand.
  { map: 2, opcode: 0x33, pp: 1, w: 0, mnemonic: "vpmovzxwd", opClass: "evex_mov", layout: "pmovzxwd", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x78, pp: 1, w: 0, mnemonic: "vpbroadcastb", opClass: "evex_broadcast", layout: "bcast8", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7a, pp: 1, w: 0, mnemonic: "vpbroadcastb", opClass: "evex_broadcast", layout: "bcast_gpr8", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x79, pp: 1, w: 0, mnemonic: "vpbroadcastw", opClass: "evex_broadcast", layout: "bcast16", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7b, pp: 1, w: 0, mnemonic: "vpbroadcastw", opClass: "evex_broadcast", layout: "bcast_gpr16", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7c, pp: 1, w: 0, mnemonic: "vpbroadcastd", opClass: "evex_broadcast", layout: "bcast_gpr32", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7c, pp: 1, w: 1, mnemonic: "vpbroadcastq", opClass: "evex_broadcast", layout: "bcast_gpr64", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x58, pp: 1, w: 0, mnemonic: "vpbroadcastd", opClass: "evex_broadcast", layout: "bcast32", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x59, pp: 1, w: 1, mnemonic: "vpbroadcastq", opClass: "evex_broadcast", layout: "bcast64", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x18, pp: 1, w: 0, mnemonic: "vbroadcastss", opClass: "evex_broadcast", layout: "bcast32", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x19, pp: 1, w: 1, mnemonic: "vbroadcastsd", opClass: "evex_broadcast", layout: "bcast64", encoding: "evex", ll: 0, minLl: 256 },
  { map: 2, opcode: 0x5a, pp: 1, w: 0, mnemonic: "vbroadcasti32x4", opClass: "evex_broadcast", layout: "bcast128", encoding: "evex", ll: 0, minLl: 256 },
  { map: 2, opcode: 0x1a, pp: 1, w: 0, mnemonic: "vbroadcastf32x4", opClass: "evex_broadcast", layout: "bcast128", encoding: "evex", ll: 0, minLl: 256 },
  { map: 1, opcode: 0x6f, pp: 3, w: 0, mnemonic: "vmovdqu8", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 3, w: 0, mnemonic: "vmovdqu8", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 3, w: 1, mnemonic: "vmovdqu16", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 3, w: 1, mnemonic: "vmovdqu16", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 2, w: 0, mnemonic: "vmovdqu32", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 2, w: 0, mnemonic: "vmovdqu32", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 2, w: 1, mnemonic: "vmovdqu64", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 2, w: 1, mnemonic: "vmovdqu64", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 1, w: 0, mnemonic: "vmovdqa32", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 1, w: 0, mnemonic: "vmovdqa32", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 1, w: 1, mnemonic: "vmovdqa64", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 1, w: 1, mnemonic: "vmovdqa64", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x10, pp: 0, w: 0, mnemonic: "vmovups", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x11, pp: 0, w: 0, mnemonic: "vmovups", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x10, pp: 1, w: 1, mnemonic: "vmovupd", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x11, pp: 1, w: 1, mnemonic: "vmovupd", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x28, pp: 0, w: 0, mnemonic: "vmovaps", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x29, pp: 0, w: 0, mnemonic: "vmovaps", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x28, pp: 1, w: 1, mnemonic: "vmovapd", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x29, pp: 1, w: 1, mnemonic: "vmovapd", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x8b, pp: 1, w: 0, mnemonic: "vpcompressd", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0, tupleDisp: 4 },
  { map: 2, opcode: 0x8b, pp: 1, w: 1, mnemonic: "vpcompressq", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0, tupleDisp: 8 },
  { map: 2, opcode: 0x89, pp: 1, w: 0, mnemonic: "vpexpandd", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0, tupleDisp: 4 },
  { map: 2, opcode: 0x89, pp: 1, w: 1, mnemonic: "vpexpandq", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0, tupleDisp: 8 },
  { map: 2, opcode: 0x8a, pp: 1, w: 0, mnemonic: "vcompressps", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0, tupleDisp: 4 },
  { map: 2, opcode: 0x8a, pp: 1, w: 1, mnemonic: "vcompresspd", opClass: "evex_mov", layout: "movstore", encoding: "evex", ll: 0, tupleDisp: 8 },
  { map: 2, opcode: 0x88, pp: 1, w: 0, mnemonic: "vexpandps", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0, tupleDisp: 4 },
  { map: 2, opcode: 0x88, pp: 1, w: 1, mnemonic: "vexpandpd", opClass: "evex_mov", layout: "movload", encoding: "evex", ll: 0, tupleDisp: 8 },
  // EVEX compare-to-mask & mov-to-mask.
  { map: 1, opcode: 0x74, pp: 1, w: 0, mnemonic: "vpcmpeqb", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x75, pp: 1, w: -1, mnemonic: "vpcmpeqw", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x76, pp: 1, w: 0, mnemonic: "vpcmpeqd", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x29, pp: 1, w: 1, mnemonic: "vpcmpeqq", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x64, pp: 1, w: 0, mnemonic: "vpcmpgtb", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x65, pp: 1, w: -1, mnemonic: "vpcmpgtw", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x66, pp: 1, w: 0, mnemonic: "vpcmpgtd", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x37, pp: 1, w: 1, mnemonic: "vpcmpgtq", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x26, pp: 1, w: 0, mnemonic: "vptestmb", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x26, pp: 1, w: 1, mnemonic: "vptestmw", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x26, pp: 2, w: 0, mnemonic: "vptestnmb", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x26, pp: 2, w: 1, mnemonic: "vptestnmw", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x27, pp: 1, w: 0, mnemonic: "vptestmd", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x27, pp: 1, w: 1, mnemonic: "vptestmq", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x27, pp: 2, w: 0, mnemonic: "vptestnmd", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x27, pp: 2, w: 1, mnemonic: "vptestnmq", opClass: "evex_cmp", layout: "cmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 3, opcode: 0x3f, pp: 1, w: 0, mnemonic: "vpcmpb", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x3e, pp: 1, w: 0, mnemonic: "vpcmpub", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x3f, pp: 1, w: 1, mnemonic: "vpcmpw", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x3e, pp: 1, w: 1, mnemonic: "vpcmpuw", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x1f, pp: 1, w: 0, mnemonic: "vpcmpd", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 3, opcode: 0x1e, pp: 1, w: 0, mnemonic: "vpcmpud", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 3, opcode: 0x1f, pp: 1, w: 1, mnemonic: "vpcmpq", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 3, opcode: 0x1e, pp: 1, w: 1, mnemonic: "vpcmpuq", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xc2, pp: 0, w: 0, mnemonic: "vcmpps", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xc2, pp: 1, w: 1, mnemonic: "vcmppd", opClass: "evex_cmp", layout: "cmp_to_mask", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x29, pp: 2, w: 0, mnemonic: "vpmovb2m", opClass: "evex_movmask", layout: "mov_to_mask", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x29, pp: 2, w: 1, mnemonic: "vpmovw2m", opClass: "evex_movmask", layout: "mov_to_mask", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x39, pp: 2, w: 0, mnemonic: "vpmovd2m", opClass: "evex_movmask", layout: "mov_to_mask", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x39, pp: 2, w: 1, mnemonic: "vpmovq2m", opClass: "evex_movmask", layout: "mov_to_mask", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x90, pp: 1, w: 0, mnemonic: "vpgatherdd", opClass: "evex_gather", layout: "gather_dd", encoding: "evex", ll: 0 },
  // AVX-512 VNNI & FP32/FP64/FP16 kernel forms (EVEX-encoded).
  { map: 2, opcode: 0x50, pp: 1, w: 0, mnemonic: "vpdpbusd", opClass: "evex_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x13, pp: 1, w: 0, mnemonic: "vcvtph2ps", opClass: "evex_cvt", layout: "pmovzxwd", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x5b, pp: 0, w: 0, mnemonic: "vcvtdq2ps", opClass: "evex_cvt", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5b, pp: 1, w: 0, mnemonic: "vcvtps2dq", opClass: "evex_cvt", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5b, pp: 2, w: 0, mnemonic: "vcvttps2dq", opClass: "evex_cvt", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x7a, pp: 3, w: 0, mnemonic: "vcvtudq2ps", opClass: "evex_cvt", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x79, pp: 0, w: 0, mnemonic: "vcvtps2udq", opClass: "evex_cvt", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x78, pp: 0, w: 0, mnemonic: "vcvttps2udq", opClass: "evex_cvt", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x54, pp: 0, w: 0, mnemonic: "vandps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x54, pp: 1, w: 1, mnemonic: "vandpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x55, pp: 0, w: 0, mnemonic: "vandnps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x55, pp: 1, w: 1, mnemonic: "vandnpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x56, pp: 0, w: 0, mnemonic: "vorps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x56, pp: 1, w: 1, mnemonic: "vorpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x57, pp: 0, w: 0, mnemonic: "vxorps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x57, pp: 1, w: 1, mnemonic: "vxorpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x58, pp: 0, w: 0, mnemonic: "vaddps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x58, pp: 1, w: 1, mnemonic: "vaddpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x5c, pp: 0, w: 0, mnemonic: "vsubps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5c, pp: 1, w: 1, mnemonic: "vsubpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x59, pp: 0, w: 0, mnemonic: "vmulps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x59, pp: 1, w: 1, mnemonic: "vmulpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x5e, pp: 0, w: 0, mnemonic: "vdivps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5e, pp: 1, w: 1, mnemonic: "vdivpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x5d, pp: 0, w: 0, mnemonic: "vminps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5d, pp: 1, w: 1, mnemonic: "vminpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x5f, pp: 0, w: 0, mnemonic: "vmaxps", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5f, pp: 1, w: 1, mnemonic: "vmaxpd", opClass: "evex_fp_arith", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x51, pp: 0, w: 0, mnemonic: "vsqrtps", opClass: "evex_fp_arith", layout: "movload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x51, pp: 1, w: 1, mnemonic: "vsqrtpd", opClass: "evex_fp_arith", layout: "movload", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x98, pp: 1, w: 0, mnemonic: "vfmadd132ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x98, pp: 1, w: 1, mnemonic: "vfmadd132pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xa8, pp: 1, w: 0, mnemonic: "vfmadd213ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xa8, pp: 1, w: 1, mnemonic: "vfmadd213pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xb8, pp: 1, w: 0, mnemonic: "vfmadd231ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xb8, pp: 1, w: 1, mnemonic: "vfmadd231pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x9a, pp: 1, w: 0, mnemonic: "vfmsub132ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x9a, pp: 1, w: 1, mnemonic: "vfmsub132pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xaa, pp: 1, w: 0, mnemonic: "vfmsub213ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xaa, pp: 1, w: 1, mnemonic: "vfmsub213pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xba, pp: 1, w: 0, mnemonic: "vfmsub231ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xba, pp: 1, w: 1, mnemonic: "vfmsub231pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x9c, pp: 1, w: 0, mnemonic: "vfnmadd132ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x9c, pp: 1, w: 1, mnemonic: "vfnmadd132pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xac, pp: 1, w: 0, mnemonic: "vfnmadd213ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xac, pp: 1, w: 1, mnemonic: "vfnmadd213pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xbc, pp: 1, w: 0, mnemonic: "vfnmadd231ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xbc, pp: 1, w: 1, mnemonic: "vfnmadd231pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x9e, pp: 1, w: 0, mnemonic: "vfnmsub132ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x9e, pp: 1, w: 1, mnemonic: "vfnmsub132pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xae, pp: 1, w: 0, mnemonic: "vfnmsub213ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xae, pp: 1, w: 1, mnemonic: "vfnmsub213pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xbe, pp: 1, w: 0, mnemonic: "vfnmsub231ps", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xbe, pp: 1, w: 1, mnemonic: "vfnmsub231pd", opClass: "evex_fp_arith", layout: "vec3_acc", encoding: "evex", ll: 0, bcstElem: 8 },
];

/** The legacy or vector register named by a VEX or EVEX ModRM field. */
function vecReg(index: number, width: VectorWidth): string {
  return vectorName(index, width);
}

function vecPrefixState(st: VecState): PrefixState {
  return {
    rexPresent: false,
    rexW: st.w,
    rexR: st.rexR,
    rexX: st.rexX,
    rexB: st.rexB,
    op16: false,
    f3: false,
    f2: false,
    lockPrefix: false,
  };
}

function vecFailure(code: string, offset: number, cur: Cursor, message: string): DecodeFailure {
  return failure(code, offset, cur.bytes, message);
}

/** bsf and bsr, bt and its write forms, and bswap. */
function decodeBitScan(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op2: number,
): DecodedInsn | DecodeFailure {
  const width = operandWidth(pfx);
  const op0r = readModRM(cur, pfx, widthBytes(width), "read");
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  const dest = regName(op0.reg, width, pfx.rexPresent);
  const src = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
  const reads: string[] = [normalizeReg(dest)];
  if (src !== null) reads.push(normalizeReg(src));
  for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
  return readableInsn(offset, cur, "bitscan", {
    opName: op2 === 0xbc ? "bsf" : "bsr",
    dstReg: dest,
    srcReg: src,
    readsRegs: reads,
    writesRegs: [normalizeReg(dest)],
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeBitTest(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op2: number,
  locked: boolean = false,
): DecodedInsn | DecodeFailure {
  const width = operandWidth(pfx);
  let name = "bt";
  if (op2 === 0xab) name = "bts";
  else if (op2 === 0xb3) name = "btr";
  else if (op2 === 0xbb) name = "btc";
  const writesBit = name !== "bt";
  const op0r = readModRM(cur, pfx, widthBytes(width), writesBit ? "readwrite" : "read");
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  const dest = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
  const src = regName(op0.reg, width, pfx.rexPresent);
  const reads: string[] = [normalizeReg(src)];
  const writes: string[] = [];
  if (dest !== null) {
    reads.push(normalizeReg(dest));
    if (writesBit) writes.push(normalizeReg(dest));
  }
  for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
  return readableInsn(offset, cur, "bittest", {
    opName: name,
    opWidth: width,
    srcWidth: width,
    dstReg: dest,
    srcReg: src,
    dstSubReg: dest !== null ? subRegOf(dest, width) : null,
    srcSubReg: subRegOf(src, width),
    flagEffect: "clobber",
    lockPrefix: locked,
    readsRegs: reads,
    writesRegs: writes,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeBitTestImm(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op2: number,
  locked: boolean = false,
): DecodedInsn | DecodeFailure {
  const width = operandWidth(pfx);
  const op0r = readModRM(cur, pfx, widthBytes(width), "read");
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  const group = op0.reg & 7;
  let name = "";
  if (group === 4) name = "bt";
  else if (group === 5) name = "bts";
  else if (group === 6) name = "btr";
  else if (group === 7) name = "btc";
  else {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `group-8 /${group} is not a form this decoder knows`,
    );
  }
  if (name !== "bt" && op0.mem !== null) {
    op0.mem.kind = "readwrite";
  }
  const imm = readImm(cur, 1, false);
  if (typeof imm !== "number") return imm;
  const dest = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
  const reads = memRegs(op0.mem).map(normalizeReg);
  const writes: string[] = [];
  if (dest !== null) {
    reads.push(normalizeReg(dest));
    if (name !== "bt") writes.push(normalizeReg(dest));
  }
  return readableInsn(offset, cur, "bittest", {
    opName: name,
    opWidth: width,
    srcWidth: width,
    dstReg: dest,
    dstSubReg: dest !== null ? subRegOf(dest, width) : null,
    flagEffect: "clobber",
    lockPrefix: locked,
    readsRegs: reads,
    writesRegs: writes,
    immediate: imm,
    immediateU32: imm,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

/** The exchange and compare-and-exchange forms, with or without a lock prefix. */
function decodeXaddCmpxchg(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op2: number,
): DecodedInsn | DecodeFailure {
  const byteOp = op2 === 0xb0 || op2 === 0xc0;
  const width: RegisterWidth = byteOp ? 8 : operandWidth(pfx);
  const isXadd = op2 === 0xc0 || op2 === 0xc1;
  const op0r = readModRM(cur, pfx, widthBytes(width), "readwrite");
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  if (pfx.lockPrefix && op0.mod === 3) {
    return failure("opcode-not-allowed", offset, cur.bytes, "a lock prefix requires a memory destination");
  }
  const regOperand = regName(op0.reg, width, pfx.rexPresent);
  const rmOperand = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
  const reads: string[] = [normalizeReg(regOperand)];
  const writes: string[] = [];
  if (rmOperand !== null) {
    reads.push(normalizeReg(rmOperand));
    writes.push(normalizeReg(rmOperand));
  }
  // `xadd` swaps its operands, so the source register receives the destination's old value.
  // `cmpxchg` does not: the source register keeps its whole value (a 32-bit form does not even
  // zero-extend it), and only the destination and RAX change.
  if (isXadd) writes.push(normalizeReg(regOperand));
  for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
  if (isXadd) {
    return readableInsn(offset, cur, "xadd", {
      opName: "xadd",
      dstReg: rmOperand,
      srcReg: regOperand,
      opWidth: width,
      readsRegs: reads,
      writesRegs: writes,
      lockPrefix: pfx.lockPrefix,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }
  // cmpxchg reads rax as the old value and writes the loaded value back to it.
  if (reads.indexOf("rax") < 0) reads.push("rax");
  writes.push("rax");
  return readableInsn(offset, cur, "cmpxchg", {
    opName: "cmpxchg",
    dstReg: rmOperand,
    srcReg: regOperand,
    opWidth: width,
    readsRegs: reads,
    writesRegs: writes,
    lockPrefix: pfx.lockPrefix,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

/**
 * Decodes `REX.W + 0f c7 /1 m128` (`cmpxchg16b`, with or without `lock`).
 * Intel SDM: compares `rdx:rax` against `m128` (16-byte aligned; `#GP` if misaligned),
 * stores `rcx:rbx` on match, loads `m128` into `rdx:rax` on mismatch, and updates `ZF`.
 * Forms without `REX.W` (`cmpxchg8b`), other `/reg` groups, and register operands (`mod === 3`)
 * remain refused fail-closed.
 */
function decodeCmpxchg16b(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
): DecodedInsn | DecodeFailure {
  if (!pfx.rexW) {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      "two-byte opcode 0f c7 without REX.W is outside the allowlist",
    );
  }
  const op0r = readModRM(cur, pfx, 16, "readwrite");
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  const group = op0.reg & 7;
  if (group !== 1) {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `two-byte opcode 0f c7 /${group} is not a form this decoder knows`,
    );
  }
  if (op0.mod === 3 || op0.mem === null) {
    return failure("opcode-not-allowed", offset, cur.bytes, "cmpxchg16b requires a memory operand");
  }
  const reads: string[] = ["rax", "rdx", "rcx", "rbx"];
  for (const r of memRegs(op0.mem)) {
    const norm = normalizeReg(r);
    if (reads.indexOf(norm) < 0) reads.push(norm);
  }
  return readableInsn(offset, cur, "cmpxchg", {
    opName: "cmpxchg16b",
    dstReg: null,
    srcReg: null,
    opWidth: 128,
    srcWidth: 128,
    readsRegs: reads,
    writesRegs: ["rax", "rdx"],
    lockPrefix: pfx.lockPrefix,
    memAccess: [op0.mem],
  });
}

/** The string forms, reached only through a rep prefix. */
function decodeRepString(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op: number,
): DecodedInsn | DecodeFailure {
  if (op === 0x90) {
    if (!pfx.f3 || pfx.op16 || pfx.rexPresent) {
      return failure("opcode-not-allowed", offset, cur.bytes, "pause is encoded as f3 90 only");
    }
    return readableInsn(offset, cur, "pause", {});
  }
  const byteOp = op === 0xa4 || op === 0xa6 || op === 0xaa || op === 0xac || op === 0xae;
  if (op !== 0xa4 && op !== 0xa5 && op !== 0xa6 && op !== 0xa7 && op !== 0xaa && op !== 0xab && op !== 0xac && op !== 0xad && op !== 0xae && op !== 0xaf) {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `opcode ${op.toString(16)} after a rep prefix is not a form this decoder knows`,
    );
  }
  const width: RegisterWidth = byteOp ? 8 : operandWidth(pfx);
  const suffix = width === 8 ? "b" : width === 16 ? "w" : width === 32 ? "d" : "q";
  const isCmp = op === 0xa6 || op === 0xa7 || op === 0xae || op === 0xaf;
  if (pfx.f2 && !isCmp) {
    return failure("opcode-not-allowed", offset, cur.bytes, "the f2 prefix is only decoded on the compare and scan forms");
  }
  let name = "";
  let reads: string[] = [];
  let writes: string[] = [];
  if (op === 0xa4 || op === 0xa5) {
    name = "movs" + suffix;
    reads = ["rsi", "rdi", "rcx"];
    writes = ["rsi", "rdi", "rcx"];
  } else if (op === 0xa6 || op === 0xa7) {
    name = "cmps" + suffix;
    reads = ["rsi", "rdi", "rcx"];
    writes = ["rsi", "rdi", "rcx"];
  } else if (op === 0xaa || op === 0xab) {
    name = "stos" + suffix;
    reads = ["rax", "rdi", "rcx"];
    writes = ["rdi", "rcx"];
  } else if (op === 0xac || op === 0xad) {
    name = "lods" + suffix;
    reads = ["rsi", "rcx"];
    writes = ["rax", "rsi", "rcx"];
  } else {
    name = "scas" + suffix;
    reads = ["rax", "rdi", "rcx"];
    writes = ["rdi", "rcx"];
  }
  return readableInsn(offset, cur, "string", {
    opName: name,
    opWidth: width,
    readsRegs: reads,
    writesRegs: writes,
    flagEffect: isCmp ? "clobber" : "none",
  });
}

const LOCKED_NAMES: readonly string[] = [
  "add", "or", "adc", "sbb", "and", "sub", "xor",
  "inc", "dec", "not", "neg",
  "bts", "btr", "btc",
  "xadd", "cmpxchg", "cmpxchg16b",
];

/** Sets the lock fact on a decoded form, and refuses a form a lock cannot modify. */
function withLock(
  result: DecodedInsn | DecodeFailure,
  offset: number,
  cur: Cursor,
  locked: boolean,
): DecodedInsn | DecodeFailure {
  if (!locked) {
    return result;
  }
  if ("ok" in result && result.ok === false) {
    return result;
  }
  const insn = result as DecodedInsn;
  if (LOCKED_NAMES.indexOf(insn.opName) < 0) {
    return failure("opcode-not-allowed", offset, cur.bytes, `${insn.opName} cannot carry a lock prefix`);
  }
  if (insn.memAccess.length === 0 || insn.dstReg !== null) {
    return failure("opcode-not-allowed", offset, cur.bytes, "a lock prefix requires a memory destination");
  }
  if (insn.lockPrefix !== true) {
    return failure("opcode-not-allowed", offset, cur.bytes, `${insn.opName} cannot carry a lock prefix`);
  }
  return insn;
}

/** The one-byte forms a lock prefix can modify. */
function decodeLocked(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op: number,
): DecodedInsn | DecodeFailure {
  if (op === 0x80 || op === 0x81 || op === 0x83) {
    return withLock(decodeGroup1(cur, offset, pfx, op, true), offset, cur, true);
  }
  if (op === 0xfe || op === 0xff) {
    return withLock(decodeIncDec(cur, offset, pfx, op, true), offset, cur, true);
  }
  if (op === 0xf6 || op === 0xf7) {
    return withLock(decodeGroup3(cur, offset, pfx, op, true), offset, cur, true);
  }
  const family = op & 0xf8;
  const form = op & 7;
  if (form <= 3) {
    if (family === 0x00) return withLock(decodeAlu(cur, offset, pfx, op, "add", true), offset, cur, true);
    if (family === 0x08) return withLock(decodeAlu(cur, offset, pfx, op, "or", true), offset, cur, true);
    if (family === 0x10) return withLock(decodeAlu(cur, offset, pfx, op, "adc", true), offset, cur, true);
    if (family === 0x18) return withLock(decodeAlu(cur, offset, pfx, op, "sbb", true), offset, cur, true);
    if (family === 0x20) return withLock(decodeAlu(cur, offset, pfx, op, "and", true), offset, cur, true);
    if (family === 0x28) return withLock(decodeAlu(cur, offset, pfx, op, "sub", true), offset, cur, true);
    if (family === 0x30) return withLock(decodeAlu(cur, offset, pfx, op, "xor", true), offset, cur, true);
  }
  return failure(
    "opcode-not-allowed",
    offset,
    cur.bytes,
    `opcode ${op.toString(16)} cannot carry a lock prefix`,
  );
}

/**
 * EVEX compresses the disp8 field: the encoded byte is a multiple of the operand's tuple
 * size, so the effective displacement is the product. VEX and the legacy encodings store
 * the displacement verbatim.
 */
function tupleScale(st: VecState, tupleBytes: number): number {
  return st.evex ? tupleBytes : 1;
}

function decodeVectorForm(
  cur: Cursor,
  offset: number,
  st: VecState,
): DecodedInsn | DecodeFailure {
  if (!need(cur, 1)) {
    return failure("undecodable", offset, cur.bytes, "truncated vector opcode");
  }
  const opcode = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  let chosen: VecForm | null = null;
  for (const form of VECTOR_FORMS) {
    if (form.map !== st.map || form.opcode !== opcode || form.pp !== st.pp) {
      continue;
    }
    if (form.w === 0 && st.w) continue;
    if (form.w === 1 && !st.w) continue;
    if (form.encoding === "vex" && st.evex) continue;
    if (form.encoding === "evex" && !st.evex) continue;
    if (form.ll !== 0 && form.ll !== st.ll) continue;
    if (form.minLl !== undefined && st.ll < form.minLl) continue;
    chosen = form;
    break;
  }
  if (chosen === null) {
    return failure(
      "undecodable",
      offset,
      cur.bytes,
      `the ${st.evex ? "EVEX" : "VEX"} encoding of map ${st.map} opcode ${opcode.toString(16)} is not a form this decoder knows`,
      "unimplemented-opcode",
    );
  }
  return decodeVectorLayout(cur, offset, st, chosen);
}

function decodeVectorLayout(
  cur: Cursor,
  offset: number,
  st: VecState,
  form: VecForm,
): DecodedInsn | DecodeFailure {
  const ll = st.ll;
  const memBytes = ll / 8;
  const p = vecPrefixState(st);
  const layout = form.layout;
  const opClass = form.opClass;
  const name = form.mnemonic;

  // EVEX masking and zeroing rules (Intel SDM Vol. 2A/2B):
  //   - `z == 1` with `aaa == 0` is `#UD` (already refused in `decodeEvex`).
  //   - `z == 1` is `#UD` on memory-destination stores, compare-to-mask, and gathers.
  //   - `vpsadbw`, `vpsrldq`, `vpslldq`, and `vpmov*2m` (`mov_to_mask`) take no opmask (`aaa == 0`, `z == 0`).
  const allowsMask =
    form.noMask !== true &&
    (layout === "vec3" ||
      layout === "vec3_acc" ||
      layout === "vec2imm" ||
      layout === "vec3imm" ||
      layout === "vec3imm_acc" ||
      layout === "movload" ||
      layout === "movstore" ||
      layout === "shiftimm" ||
      layout === "shiftimm_d" ||
      layout === "shiftimm_evex" ||
      layout === "pmovzxwd" ||
      layout === "bcast8" ||
      layout === "bcast16" ||
      layout === "bcast32" ||
      layout === "bcast64" ||
      layout === "bcast128" ||
      layout === "bcast_gpr8" ||
      layout === "bcast_gpr16" ||
      layout === "bcast_gpr32" ||
      layout === "bcast_gpr64" ||
      layout === "cmp_to_mask" ||
      layout === "cmp_to_mask_noimm" ||
      layout === "gather_dd");
  const allowsZeroing =
    form.noMask !== true &&
    (layout === "vec3" ||
      layout === "vec3_acc" ||
      layout === "vec2imm" ||
      layout === "vec3imm" ||
      layout === "vec3imm_acc" ||
      layout === "movload" ||
      layout === "movstore" ||
      layout === "shiftimm" ||
      layout === "shiftimm_d" ||
      layout === "shiftimm_evex" ||
      layout === "pmovzxwd" ||
      layout === "bcast8" ||
      layout === "bcast16" ||
      layout === "bcast32" ||
      layout === "bcast64" ||
      layout === "bcast128" ||
      layout === "bcast_gpr8" ||
      layout === "bcast_gpr16" ||
      layout === "bcast_gpr32" ||
      layout === "bcast_gpr64");
  if (st.evex && st.aaa !== 0 && !allowsMask) {
    return failure("opcode-not-allowed", offset, cur.bytes, `a masked ${name} is not a form this decoder knows`);
  }
  if (st.evex && st.zeroing && !allowsZeroing) {
    return failure("opcode-not-allowed", offset, cur.bytes, `a zero-masked ${name} is architecturally undefined`);
  }
  const layoutMayBroadcast =
    layout === "vec3" ||
    layout === "vec3_acc" ||
    layout === "vec2imm" ||
    layout === "vec3imm" ||
    layout === "vec3imm_acc" ||
    layout === "shiftimm_evex" ||
    layout === "movload" ||
    layout === "cmp_to_mask" ||
    layout === "cmp_to_mask_noimm";
  if (st.evex && st.broadcast && !layoutMayBroadcast) {
    return failure("opcode-not-allowed", offset, cur.bytes, `${name} does not support EVEX broadcast`);
  }
  const evexMaskVal: number | undefined = st.evex && st.aaa !== 0 ? st.aaa : undefined;
  const evexZeroingVal: boolean | undefined = st.evex && st.zeroing ? true : undefined;

  const evexRegIdx = (reg: number): number => reg | (st.evex && st.rexR2 ? 16 : 0);
  const evexRmIdx = (rm: number, mod: number): number => rm | (st.evex && st.rexX && mod === 3 ? 16 : 0);

  const resolveMemSpec = (
    opLabel: string,
    bcstElem: 4 | 8 | undefined,
    defaultTupleBytes: number,
  ): { ok: true; width: number; dispScale: number; broadcast: boolean } | DecodeFailure => {
    if (st.evex && st.broadcast) {
      if (bcstElem === undefined) {
        return failure("opcode-not-allowed", offset, cur.bytes, `${opLabel} does not support EVEX broadcast`);
      }
      if (!need(cur, 1)) {
        return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
      }
      if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
        return failure("opcode-not-allowed", offset, cur.bytes, `EVEX broadcast on ${opLabel} requires a memory operand`);
      }
      return { ok: true, width: bcstElem, dispScale: bcstElem, broadcast: true };
    }
    return { ok: true, width: memBytes, dispScale: tupleScale(st, defaultTupleBytes), broadcast: false };
  };

  if (layout === "vzero") {
    if (st.vvvv !== 0 || st.pp !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no sources`);
    }
    // `vzeroupper` keeps each low 128-bit half and zeroes bits 255:128 of all 16 ymm registers.
    const zeroed: string[] = [];
    for (let v = 0; v < 16; v++) zeroed.push("ymm" + String(v));
    return readableInsn(offset, cur, opClass, { opName: name, opWidth: ll, writesRegs: zeroed });
  }

  if (layout === "vec3" || layout === "vec3_acc") {
    const ms = resolveMemSpec(name, form.bcstElem, form.tupleDisp !== undefined ? form.tupleDisp : memBytes);
    if (ms.ok === false) return ms;
    const op0r = readModRM(cur, p, ms.width, "read", ms.dispScale);
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = vecReg(evexRegIdx(op0.reg), ll);
    const src1 = vecReg(st.vvvv, ll);
    const src2 = op0.mod === 3 ? vecReg(evexRmIdx(op0.rm, op0.mod), ll) : null;
    const reads: string[] = [src1];
    if (layout === "vec3_acc") {
      reads.push(dst);
    }
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing && layout !== "vec3_acc") reads.push(dst);
    }
    if (src2 !== null) reads.push(src2);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: ll,
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
      evexBroadcast: ms.broadcast ? true : undefined,
    });
  }

  if (layout === "vec3_cnt128") {
    const op0r = readModRM(cur, p, 16, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = vecReg(evexRegIdx(op0.reg), ll);
    const src1 = vecReg(st.vvvv, ll);
    const src2 = op0.mod === 3 ? xmmName(op0.rm) : null;
    const reads: string[] = [src1];
    if (src2 !== null) reads.push(src2);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: ll,
      srcWidth: 128,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vec2imm") {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const ms = resolveMemSpec(name, form.bcstElem, form.tupleDisp !== undefined ? form.tupleDisp : memBytes);
    if (ms.ok === false) return ms;
    const op0r = readModRM(cur, p, ms.width, "read", ms.dispScale);
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = vecReg(evexRegIdx(op0.reg), ll);
    const src = op0.mod === 3 ? vecReg(evexRmIdx(op0.rm, op0.mod), ll) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(src);
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing) reads.push(dst);
    }
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: ll,
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: [dst],
      immediate: imm,
      immediateU32: imm,
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
      evexBroadcast: ms.broadcast ? true : undefined,
    });
  }

  if (layout === "vec3imm" || layout === "vec3imm_acc") {
    const ms = resolveMemSpec(name, form.bcstElem, form.tupleDisp !== undefined ? form.tupleDisp : memBytes);
    if (ms.ok === false) return ms;
    const op0r = readModRM(cur, p, ms.width, "read", ms.dispScale);
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = vecReg(evexRegIdx(op0.reg), ll);
    const src1 = vecReg(st.vvvv, ll);
    const src2 = op0.mod === 3 ? vecReg(evexRmIdx(op0.rm, op0.mod), ll) : null;
    const reads: string[] = [src1];
    if (layout === "vec3imm_acc") {
      reads.push(dst);
    }
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing && layout !== "vec3imm_acc") reads.push(dst);
    }
    if (src2 !== null) reads.push(src2);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: ll,
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: [dst],
      immediate: imm,
      immediateU32: imm,
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
      evexBroadcast: ms.broadcast ? true : undefined,
    });
  }

  if (layout === "insert128") {
    const op0r = readModRM(cur, p, 16, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = vecReg(op0.reg, 256);
    const src1 = vecReg(st.vvvv, 256);
    const src2 = op0.mod === 3 ? xmmName(op0.rm) : null;
    const reads: string[] = [src1];
    if (src2 !== null) reads.push(src2);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: 256,
      srcWidth: 128,
      readsRegs: reads,
      writesRegs: [dst],
      immediate: imm,
      immediateU32: imm,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vptest") {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const op0r = readModRM(cur, p, memBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const src1 = vecReg(op0.reg, ll);
    const src2 = op0.mod === 3 ? vecReg(op0.rm, ll) : null;
    const reads: string[] = [src1];
    if (src2 !== null) reads.push(src2);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: null,
      srcReg: src1,
      srcReg2: src2,
      opWidth: ll,
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: [],
      flagEffect: "clobber",
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "shiftimm" || layout === "shiftimm_d" || layout === "shiftimm_vex" || layout === "shiftimm_evex") {
    if (!need(cur, 1)) {
      return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    }
    const peekModrm = cur.bytes[cur.pos] as number;
    const grp = (peekModrm >> 3) & 7;
    let shiftName = name;
    let shiftBcstElem: 4 | 8 | undefined = undefined;
    let shiftAllowsMask = true;
    if (layout === "shiftimm_evex") {
      if (form.opcode === 0x71) {
        if (grp === 2) shiftName = "vpsrlw";
        else if (grp === 4) shiftName = "vpsraw";
        else if (grp === 6) shiftName = "vpsllw";
        else return failure("opcode-not-allowed", offset, cur.bytes, `group-12 /${grp} is not a form this decoder knows`);
      } else if (form.opcode === 0x72) {
        if (!st.w) {
          shiftBcstElem = 4;
          if (grp === 0) shiftName = "vprord";
          else if (grp === 1) shiftName = "vprold";
          else if (grp === 2) shiftName = "vpsrld";
          else if (grp === 4) shiftName = "vpsrad";
          else if (grp === 6) shiftName = "vpslld";
          else return failure("opcode-not-allowed", offset, cur.bytes, `group-13 /${grp} is not a form this decoder knows`);
        } else {
          shiftBcstElem = 8;
          if (grp === 0) shiftName = "vprorq";
          else if (grp === 1) shiftName = "vprolq";
          else if (grp === 4) shiftName = "vpsraq";
          else return failure("opcode-not-allowed", offset, cur.bytes, `group-13 /${grp} with EVEX.W=1 is not a form this decoder knows`);
        }
      } else {
        if (grp === 3) {
          shiftName = "vpsrldq";
          shiftAllowsMask = false;
        } else if (grp === 7) {
          shiftName = "vpslldq";
          shiftAllowsMask = false;
        } else if (grp === 2 && st.w) {
          shiftName = "vpsrlq";
          shiftBcstElem = 8;
        } else if (grp === 6 && st.w) {
          shiftName = "vpsllq";
          shiftBcstElem = 8;
        } else {
          return failure("opcode-not-allowed", offset, cur.bytes, `group-14 /${grp} is not a form this decoder knows`);
        }
      }
      if (!shiftAllowsMask && (st.aaa !== 0 || st.zeroing)) {
        return failure("opcode-not-allowed", offset, cur.bytes, `a masked ${shiftName} is architecturally undefined`);
      }
    } else if (layout === "shiftimm_vex") {
      if (form.opcode === 0x71) {
        if (grp === 2) shiftName = "vpsrlw";
        else if (grp === 4) shiftName = "vpsraw";
        else if (grp === 6) shiftName = "vpsllw";
        else return failure("opcode-not-allowed", offset, cur.bytes, `group-12 /${grp} is not a form this decoder knows`);
      } else if (form.opcode === 0x72) {
        if (grp === 2) shiftName = "vpsrld";
        else if (grp === 4) shiftName = "vpsrad";
        else if (grp === 6) shiftName = "vpslld";
        else return failure("opcode-not-allowed", offset, cur.bytes, `group-13 /${grp} is not a form this decoder knows`);
      } else {
        if (grp === 2) shiftName = "vpsrlq";
        else if (grp === 3) shiftName = "vpsrldq";
        else if (grp === 6) shiftName = "vpsllq";
        else if (grp === 7) shiftName = "vpslldq";
        else return failure("opcode-not-allowed", offset, cur.bytes, `group-14 /${grp} is not a form this decoder knows`);
      }
    } else if (layout === "shiftimm_d") {
      if (grp === 2) shiftName = "vpsrld";
      else if (grp === 6) shiftName = "vpslld";
      else {
        return failure("opcode-not-allowed", offset, cur.bytes, `group-13 /${grp} is not a form this decoder knows`);
      }
    } else {
      const digit = name === "vpsrlw" ? 2 : 3;
      if (grp !== digit) {
        return failure("opcode-not-allowed", offset, cur.bytes, `group-12 /${grp} is not a form this decoder knows`);
      }
    }
    const ms = resolveMemSpec(shiftName, shiftBcstElem, memBytes);
    if (ms.ok === false) return ms;
    const op0r = readModRM(cur, p, ms.width, "read", ms.dispScale);
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (!st.evex && op0.mod !== 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${shiftName} by an immediate requires a register source`);
    }
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = vecReg(st.vvvv, ll);
    const src = op0.mod === 3 ? vecReg(evexRmIdx(op0.rm, op0.mod), ll) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(src);
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing) reads.push(dst);
    }
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: shiftName,
      dstReg: dst,
      srcReg: src,
      opWidth: ll,
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: [dst],
      immediate: imm,
      immediateU32: imm,
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
      evexBroadcast: ms.broadcast ? true : undefined,
    });
  }

  if (layout === "pmovzxwd") {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const srcBits: VectorWidth = ll === 512 ? 256 : 128;
    const srcBytes = ll === 512 ? 32 : ll === 256 ? 16 : 8;
    const op0r = readModRM(cur, p, srcBytes, "read", tupleScale(st, srcBytes));
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = vecReg(evexRegIdx(op0.reg), ll);
    const src = op0.mod === 3 ? vecReg(evexRmIdx(op0.rm, op0.mod), srcBits) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(src);
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing) reads.push(dst);
    }
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: ll,
      srcWidth: srcBits,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
    });
  }

  if (
    layout === "vec2" ||
    layout === "vec2_widen" ||
    layout === "vec2_widen4" ||
    layout === "vec2_widen8" ||
    layout === "vec2_narrow" ||
    layout === "vec2_ddup"
  ) {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const isWiden = layout === "vec2_widen" || layout === "vec2_widen4" || layout === "vec2_widen8";
    const dstWidth: 128 | 256 | 512 = layout === "vec2_narrow" ? 128 : ll;
    const srcRegWidth: 128 | 256 | 512 = isWiden ? 128 : ll;
    const srcMemBytes =
      layout === "vec2_widen"
        ? ll === 256
          ? 16
          : 8
        : layout === "vec2_widen4"
          ? ll === 256
            ? 8
            : 4
          : layout === "vec2_widen8"
            ? ll === 256
              ? 4
              : 2
            : layout === "vec2_ddup" && ll === 128
              ? 8
              : memBytes;
    const op0r = readModRM(cur, p, srcMemBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = vecReg(op0.reg, dstWidth);
    const src = op0.mod === 3 ? vecReg(op0.rm, srcRegWidth) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(src);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    const srcMemWidth: OperandWidth =
      srcMemBytes === 2
        ? 16
        : srcMemBytes === 4
          ? 32
          : srcMemBytes === 8
            ? 64
            : srcMemBytes === 16
              ? 128
              : srcMemBytes === 32
                ? 256
                : 512;
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: dstWidth,
      srcWidth: src !== null ? srcRegWidth : srcMemWidth,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vcvtps2ph") {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const dstMemBytes = ll === 256 ? 16 : 8;
    const op0r = readModRM(cur, p, dstMemBytes, "write");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const src = vecReg(op0.reg, ll);
    const dst = op0.mod === 3 ? xmmName(op0.rm) : null;
    const reads: string[] = [src];
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: dst !== null ? 128 : ((dstMemBytes * 8) as OperandWidth),
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: dst === null ? [] : [dst],
      immediate: imm,
      immediateU32: imm,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vec3_s4" || layout === "vec3_s8") {
    const sBytes = layout === "vec3_s4" ? 4 : 8;
    const op0r = readModRM(cur, p, sBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = xmmName(op0.reg);
    const src1 = xmmName(st.vvvv);
    const src2 = op0.mod === 3 ? xmmName(op0.rm) : null;
    const reads: string[] = [src1];
    if (opClass === "avx_fma") reads.push(dst);
    if (src2 !== null) reads.push(src2);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: 128,
      srcWidth: 128,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vec3imm_s4" || layout === "vec3imm_s8") {
    const sBytes = layout === "vec3imm_s4" ? 4 : 8;
    const op0r = readModRM(cur, p, sBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = xmmName(op0.reg);
    const src1 = xmmName(st.vvvv);
    const src2 = op0.mod === 3 ? xmmName(op0.rm) : null;
    const reads: string[] = [src1];
    if (src2 !== null) reads.push(src2);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: 128,
      srcWidth: 128,
      immediate: imm,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (
    layout === "vmov_scalar_load4" ||
    layout === "vmov_scalar_load8" ||
    layout === "vmov_scalar_store4" ||
    layout === "vmov_scalar_store8"
  ) {
    const store = layout === "vmov_scalar_store4" || layout === "vmov_scalar_store8";
    const sBytes = layout === "vmov_scalar_load4" || layout === "vmov_scalar_store4" ? 4 : 8;
    const op0r = readModRM(cur, p, sBytes, store ? "write" : "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (op0.mod !== 3) {
      if (st.vvvv !== 0) {
        return failure("opcode-not-allowed", offset, cur.bytes, `${name} memory form carries no third operand`);
      }
      const reg = xmmName(op0.reg);
      const reads = store ? [reg] : [];
      const writes = store ? [] : [reg];
      for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
      return readableInsn(offset, cur, opClass, {
        opName: name,
        dstReg: store ? null : reg,
        srcReg: store ? reg : null,
        opWidth: 128,
        srcWidth: 128,
        readsRegs: reads,
        writesRegs: writes,
        memAccess: op0.mem === null ? [] : [op0.mem],
      });
    }
    const dst = store ? xmmName(op0.rm) : xmmName(op0.reg);
    const src1 = xmmName(st.vvvv);
    const src2 = store ? xmmName(op0.reg) : xmmName(op0.rm);
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: 128,
      srcWidth: 128,
      readsRegs: [src1, src2],
      writesRegs: [dst],
    });
  }

  if (layout === "vpextr_gpr") {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const gprBits: 32 | 64 = st.w ? 64 : 32;
    const memBytes = gprBits === 64 ? 8 : 4;
    const op0r = readModRM(cur, p, memBytes, "write");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const src = xmmName(op0.reg);
    const dst = op0.mod === 3 ? regName(op0.rm, gprBits, true) : null;
    const reads = [src];
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: gprBits,
      srcWidth: 128,
      immediate: imm,
      readsRegs: reads,
      writesRegs: dst === null ? [] : [normalizeReg(dst)],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vpinsr_gpr") {
    const gprBits: 32 | 64 = st.w ? 64 : 32;
    const memBytes = gprBits === 64 ? 8 : 4;
    const op0r = readModRM(cur, p, memBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = xmmName(op0.reg);
    const src1 = xmmName(st.vvvv);
    const src2 = op0.mod === 3 ? regName(op0.rm, gprBits, true) : null;
    const reads = [src1];
    if (src2 !== null) reads.push(normalizeReg(src2));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: 128,
      srcWidth: gprBits,
      immediate: imm,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vec4_is4") {
    const vecWidth: 128 | 256 = st.ll === 256 ? 256 : 128;
    const memBytes = vecWidth / 8;
    const op0r = readModRM(cur, p, memBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = vectorName(op0.reg, vecWidth);
    const src1 = vectorName(st.vvvv, vecWidth);
    const src2 = op0.mod === 3 ? vectorName(op0.rm, vecWidth) : null;
    const ctrl = vectorName((imm >> 4) & 0xf, vecWidth);
    const reads = [src1];
    if (src2 !== null) reads.push(src2);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    reads.push(ctrl);
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      ctrlReg: ctrl,
      opWidth: vecWidth,
      srcWidth: vecWidth,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vmovq_load" || layout === "vmovq_store") {
    const store = layout === "vmovq_store";
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const op0r = readModRM(cur, p, 8, store ? "write" : "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const reg = xmmName(op0.reg);
    const rmReg = op0.mod === 3 ? xmmName(op0.rm) : null;
    const dstReg = store ? rmReg : reg;
    const srcReg = store ? reg : rmReg;
    const reads = store ? [reg] : rmReg === null ? [] : [rmReg];
    const writes = store ? (rmReg === null ? [] : [rmReg]) : [reg];
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg,
      srcReg,
      opWidth: 128,
      srcWidth: 128,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vcomi4" || layout === "vcomi8") {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const sBytes = layout === "vcomi4" ? 4 : 8;
    const op0r = readModRM(cur, p, sBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const reg = xmmName(op0.reg);
    const rmReg = op0.mod === 3 ? xmmName(op0.rm) : null;
    const reads: string[] = [reg];
    if (rmReg !== null) reads.push(rmReg);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: reg,
      srcReg: rmReg,
      opWidth: 128,
      srcWidth: 128,
      readsRegs: reads,
      writesRegs: [],
      flagEffect: "clobber",
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vcvt_si2fp") {
    const gw: RegisterWidth = st.w ? 64 : 32;
    const op0r = readModRM(cur, p, widthBytes(gw), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = xmmName(op0.reg);
    const src1 = xmmName(st.vvvv);
    const src2 = op0.mod === 3 ? regName(op0.rm, gw, true) : null;
    const reads: string[] = [src1];
    if (src2 !== null) reads.push(normalizeReg(src2));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: 128,
      srcWidth: gw,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "vcvt_fp2si4" || layout === "vcvt_fp2si8") {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const gw: RegisterWidth = st.w ? 64 : 32;
    const sBytes = layout === "vcvt_fp2si4" ? 4 : 8;
    const op0r = readModRM(cur, p, sBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = regName(op0.reg, gw, true);
    const src = op0.mod === 3 ? xmmName(op0.rm) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(src);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: gw,
      srcWidth: 128,
      dstSubReg: subRegOf(dst, gw),
      readsRegs: reads,
      writesRegs: [normalizeReg(dst)],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "bmi_mulx") {
    const gw: RegisterWidth = st.w ? 64 : 32;
    const op0r = readModRM(cur, p, widthBytes(gw), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dstHi = regName(op0.reg, gw, true);
    const dstLo = regName(st.vvvv, gw, true);
    const src = op0.mod === 3 ? regName(op0.rm, gw, true) : null;
    const reads: string[] = ["rdx"];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    const writes: string[] = [normalizeReg(dstHi)];
    if (normalizeReg(dstLo) !== normalizeReg(dstHi)) writes.push(normalizeReg(dstLo));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dstHi,
      srcReg: src,
      ctrlReg: dstLo,
      opWidth: gw,
      srcWidth: gw,
      dstSubReg: subRegOf(dstHi, gw),
      readsRegs: reads,
      writesRegs: writes,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "bmi_rorx") {
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third register operand`);
    }
    const gw: RegisterWidth = st.w ? 64 : 32;
    const op0r = readModRM(cur, p, widthBytes(gw), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = regName(op0.reg, gw, true);
    const src = op0.mod === 3 ? regName(op0.rm, gw, true) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: gw,
      srcWidth: gw,
      dstSubReg: subRegOf(dst, gw),
      immediate: imm,
      readsRegs: reads,
      writesRegs: [normalizeReg(dst)],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "movload" || layout === "movstore") {
    const store = layout === "movstore";
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const defaultTuple = form.tupleDisp !== undefined ? form.tupleDisp : memBytes;
    const ms = store
      ? { ok: true as const, width: memBytes, dispScale: tupleScale(st, defaultTuple), broadcast: false }
      : resolveMemSpec(name, form.bcstElem, defaultTuple);
    if (ms.ok === false) return ms;
    const op0r = readModRM(cur, p, ms.width, store ? "write" : "read", ms.dispScale);
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (store && op0.mod !== 3 && st.evex && st.zeroing) {
      return failure("opcode-not-allowed", offset, cur.bytes, `a zero-masked memory store ${name} is architecturally undefined`);
    }
    const reg = vecReg(evexRegIdx(op0.reg), ll);
    const rmReg = op0.mod === 3 ? vecReg(evexRmIdx(op0.rm, op0.mod), ll) : null;
    const dstReg = store ? rmReg : reg;
    const srcReg = store ? reg : rmReg;
    const reads = store ? [reg] : rmReg === null ? [] : [rmReg];
    const writes = store ? (rmReg === null ? [] : [rmReg]) : [reg];
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing && dstReg !== null) reads.push(dstReg);
    }
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg,
      srcReg,
      opWidth: ll,
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
      evexBroadcast: ms.broadcast ? true : undefined,
    });
  }

  if (layout === "gprfromvec") {
    const op0r = readModRM(cur, p, memBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (op0.mod !== 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a register source`);
    }
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const dst = regName(op0.reg, 32, false);
    const src = vecReg(op0.rm, ll);
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: 32,
      srcWidth: ll,
      readsRegs: [src],
      writesRegs: [normalizeReg(dst)],
    });
  }

  if (layout === "vectogpr" || layout === "gprdstvecsrc") {
    const toVector = layout === "vectogpr";
    const gprWidth: RegisterWidth = st.w ? 64 : 32;
    const op0r = readModRM(cur, p, widthBytes(gprWidth), toVector ? "read" : "write");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (st.vvvv !== 0 || ll !== 128) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries one source and a 128-bit vector register`);
    }
    const regVec = xmmName(op0.reg);
    const rmReg = op0.mod === 3 ? regName(op0.rm, gprWidth, false) : null;
    const dstReg = toVector ? regVec : rmReg;
    const srcReg = toVector ? rmReg : regVec;
    const reads: string[] = [];
    if (toVector) {
      if (rmReg !== null) reads.push(normalizeReg(rmReg));
    } else {
      reads.push(regVec);
    }
    const writes = toVector ? [regVec] : rmReg === null ? [] : [normalizeReg(rmReg)];
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg,
      srcReg,
      opWidth: toVector ? 128 : gprWidth,
      srcWidth: toVector ? gprWidth : 128,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "bcast8" || layout === "bcast16" || layout === "bcast32" || layout === "bcast64") {
    const elemBytes = layout === "bcast8" ? 1 : layout === "bcast16" ? 2 : layout === "bcast32" ? 4 : 8;
    const op0r = readModRM(cur, p, elemBytes, "read", tupleScale(st, elemBytes));
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const dst = vecReg(evexRegIdx(op0.reg), ll);
    const src = op0.mod === 3 ? xmmName(evexRmIdx(op0.rm, op0.mod)) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(src);
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing) reads.push(dst);
    }
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: ll,
      srcWidth: src !== null && st.evex ? 128 : (elemBytes * 8) as OperandWidth,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
    });
  }

  if (layout === "bcast_gpr8" || layout === "bcast_gpr16" || layout === "bcast_gpr32" || layout === "bcast_gpr64") {
    if (!need(cur, 1)) return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) !== 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} from GPR requires a register source`);
    }
    const gprW: RegisterWidth = layout === "bcast_gpr64" ? 64 : 32;
    const op0r = readModRM(cur, p, widthBytes(gprW), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const dst = vecReg(evexRegIdx(op0.reg), ll);
    const src = regName(op0.rm, gprW, false);
    const reads: string[] = [normalizeReg(src)];
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing) reads.push(dst);
    }
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: ll,
      srcWidth: gprW,
      readsRegs: reads,
      writesRegs: [dst],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
    });
  }

  if (layout === "bcast128") {
    if (st.evex && ll === 128) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires 256-bit or 512-bit vector length`);
    }
    if (!need(cur, 1)) {
      return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    }
    if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a memory source`);
    }
    if (st.vvvv !== 0 || (st.evex && ll === 128)) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const op0r = readModRM(cur, p, 16, "read", tupleScale(st, 16));
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = vecReg(evexRegIdx(op0.reg), ll);
    const reads: string[] = memRegs(op0.mem).map(normalizeReg);
    if (st.evex && st.aaa !== 0) {
      reads.push(maskName(st.aaa));
      if (!st.zeroing) reads.push(dst);
    }
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      opWidth: ll,
      srcWidth: 128,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
    });
  }

  if (layout === "extract") {
    const op0r = readModRM(cur, p, 16, "write");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    const imm = readImm(cur, 1, false);
    if (typeof imm !== "number") return imm;
    const dst = op0.mod === 3 ? xmmName(op0.rm) : null;
    const src = vecReg(op0.reg, 256);
    const reads = [src];
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: 128,
      srcWidth: 256,
      readsRegs: reads,
      writesRegs: dst === null ? [] : [dst],
      immediate: imm,
      immediateU32: imm,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "bmi") {
    const gprWidth: RegisterWidth = st.w ? 64 : 32;
    const op0r = readModRM(cur, p, widthBytes(gprWidth), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = regName(op0.reg, gprWidth, false);
    const src = op0.mod === 3 ? regName(op0.rm, gprWidth, false) : null;
    const index = regName(st.vvvv, gprWidth, false);
    const reads: string[] = [normalizeReg(index)];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      srcReg2: index,
      ctrlReg: index,
      opWidth: gprWidth,
      srcWidth: gprWidth,
      readsRegs: reads,
      writesRegs: [normalizeReg(dst)],
      flagEffect: name === "shlx" || name === "shrx" || name === "sarx" ? "none" : "clobber",
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "bmi_andn") {
    const gprWidth: RegisterWidth = st.w ? 64 : 32;
    const op0r = readModRM(cur, p, widthBytes(gprWidth), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dst = regName(op0.reg, gprWidth, false);
    const src1 = regName(st.vvvv, gprWidth, false);
    const src2 = op0.mod === 3 ? regName(op0.rm, gprWidth, false) : null;
    const reads: string[] = [normalizeReg(src1)];
    if (src2 !== null) reads.push(normalizeReg(src2));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: gprWidth,
      srcWidth: gprWidth,
      readsRegs: reads,
      writesRegs: [normalizeReg(dst)],
      flagEffect: name === "andn" ? "clobber" : "none",
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "bmi_unary") {
    const gprWidth: RegisterWidth = st.w ? 64 : 32;
    const op0r = readModRM(cur, p, widthBytes(gprWidth), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const grp = op0.reg & 7;
    let bmiName = "";
    if (grp === 1) bmiName = "blsr";
    else if (grp === 2) bmiName = "blsmsk";
    else if (grp === 3) bmiName = "blsi";
    else {
      return failure("opcode-not-allowed", offset, cur.bytes, `BMI group /${grp} is not a form this decoder knows`);
    }
    const dst = regName(st.vvvv, gprWidth, false);
    const src = op0.mod === 3 ? regName(op0.rm, gprWidth, false) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: bmiName,
      dstReg: dst,
      srcReg: src,
      opWidth: gprWidth,
      srcWidth: gprWidth,
      readsRegs: reads,
      writesRegs: [normalizeReg(dst)],
      flagEffect: "clobber",
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "gather_dd") {
    if (!st.evex || st.aaa === 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a non-zero mask register k1..k7`);
    }
    if ((st.vvvv & 0xf) !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no vvvv operand`);
    }
    if (!need(cur, 1)) return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    const modrm = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    const mod = modrm >> 6;
    const rmLow = modrm & 7;
    if (mod === 3 || rmLow !== 4) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a VSIB memory operand`);
    }
    if (!need(cur, 1)) return failure("undecodable", offset, cur.bytes, "truncated VSIB byte");
    const sib = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    const scale = 1 << (sib >> 6);
    const indexIdx = ((sib >> 3) & 7) | (st.rexX ? 8 : 0) | ((st.vvvv & 16) !== 0 ? 16 : 0);
    const baseLow = sib & 7;
    let base: string | null = null;
    let disp = 0;
    if (baseLow === 5 && mod === 0) {
      if (!need(cur, 4)) return failure("undecodable", offset, cur.bytes, "truncated disp32 in VSIB");
      disp = readIntLE(cur.bytes, cur.pos, 4);
      cur.pos += 4;
    } else {
      base = REG64[baseLow + (st.rexB ? 8 : 0)] as string;
    }
    if (mod === 1) {
      if (!need(cur, 1)) return failure("undecodable", offset, cur.bytes, "truncated disp8 in VSIB");
      disp = readIntLE(cur.bytes, cur.pos, 1) * 4;
      cur.pos += 1;
    } else if (mod === 2) {
      if (!need(cur, 4)) return failure("undecodable", offset, cur.bytes, "truncated disp32 in VSIB");
      disp = readIntLE(cur.bytes, cur.pos, 4);
      cur.pos += 4;
    }
    const dstIdx = evexRegIdx(((modrm >> 3) & 7) | (st.rexR ? 8 : 0));
    if (dstIdx === indexIdx) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} destination and VSIB index registers must differ`);
    }
    const dst = vecReg(dstIdx, ll);
    const indexVec = vecReg(indexIdx, ll);
    const mask = maskName(st.aaa);
    const reads: string[] = [mask, indexVec];
    if (base !== null) reads.push(normalizeReg(base));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      opWidth: ll,
      srcWidth: 32,
      readsRegs: reads,
      writesRegs: [dst, mask],
      memAccess: [{ kind: "read", base, index: indexVec, scale, disp, width: 4, ripRelative: false }],
      evexMask: evexMaskVal,
    });
  }

  if (layout === "kmov_mk") {
    if (ll !== 128 || st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a 128-bit vector length and no third operand`);
    }
    if (!need(cur, 1)) {
      return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    }
    if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} store requires a memory destination`);
    }
    const memWidthBytes = name === "kmovq" ? 8 : name === "kmovd" ? 4 : name === "kmovw" ? 2 : 1;
    const op0r = readModRM(cur, p, memWidthBytes, "write");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if ((op0.reg & 7) !== op0.reg) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} names a mask register from k0 to k7`);
    }
    const srcMask = maskName(op0.reg & 7);
    const reads: string[] = [srcMask];
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: null,
      srcReg: srcMask,
      opWidth: (memWidthBytes * 8) as OperandWidth,
      srcWidth: 64,
      readsRegs: reads,
      writesRegs: [],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "kmov_kk" || layout === "kmov_kr" || layout === "kmov_rk" || layout === "kortest") {
    if (ll !== 128 || st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a 128-bit vector length and no third operand`);
    }
    const needRegRm = layout !== "kmov_kk";
    if (!need(cur, 1)) {
      return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    }
    if (needRegRm && ((cur.bytes[cur.pos] as number) >> 6) !== 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a register operand`);
    }
    const gprWidth: RegisterWidth = st.w && name === "kmovq" ? 64 : 32;
    const memWidthBytes = name === "kmovq" ? 8 : name === "kmovd" ? 4 : name === "kmovw" ? 2 : 1;
    const op0r = readModRM(cur, p, memWidthBytes, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if (layout !== "kmov_rk" && (op0.reg & 7) !== op0.reg) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} names a mask register from k0 to k7`);
    }
    if ((layout === "kmov_rk" || layout === "kortest" || (layout === "kmov_kk" && op0.mod === 3)) && (op0.rm & 7) !== op0.rm) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} names a mask register from k0 to k7`);
    }
    const dstMask = maskName(op0.reg & 7);
    const rmMask = op0.mod === 3 ? maskName(op0.rm & 7) : null;
    const reads: string[] = [];
    const writes: string[] = [];
    let dstReg: string | null = dstMask;
    let srcReg: string | null = rmMask;
    let opWidth: OperandWidth = 64;
    let srcWidth: OperandWidth = 64;
    if (layout === "kmov_kr") {
      const gpr = op0.mod === 3 ? regName(op0.rm, gprWidth, false) : null;
      if (gpr === null) {
        return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a register source`);
      }
      srcReg = gpr;
      srcWidth = gprWidth;
      reads.push(normalizeReg(gpr));
      writes.push(dstMask);
    } else if (layout === "kmov_rk") {
      const gpr = regName(op0.reg, gprWidth, false);
      dstReg = gpr;
      opWidth = gprWidth;
      reads.push(rmMask === null ? "" : rmMask);
      writes.push(normalizeReg(gpr));
    } else if (layout === "kortest") {
      // kortest sets flags from the two masks and writes no register.
      if (rmMask !== null) reads.push(rmMask);
      reads.push(dstMask);
    } else {
      if (rmMask !== null) reads.push(rmMask);
      writes.push(dstMask);
    }
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg,
      srcReg,
      opWidth,
      srcWidth,
      readsRegs: reads,
      writesRegs: writes,
      flagEffect: layout === "kortest" ? "clobber" : "none",
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  if (layout === "kbin" || layout === "kunary" || layout === "kshift") {
    if (!need(cur, 1)) return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) !== 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires register mask operands`);
    }
    const op0r = readModRM(cur, p, 8, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if ((op0.reg & 7) !== op0.reg || (op0.rm & 7) !== op0.rm) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} names a mask register from k0 to k7`);
    }
    const dst = maskName(op0.reg & 7);
    const src2 = maskName(op0.rm & 7);
    if (layout === "kbin") {
      if (st.vvvv > 7) {
        return failure("opcode-not-allowed", offset, cur.bytes, `${name} names a mask register from k0 to k7`);
      }
      const src1 = maskName(st.vvvv);
      return readableInsn(offset, cur, opClass, {
        opName: name,
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        opWidth: 64,
        srcWidth: 64,
        readsRegs: [src1, src2],
        writesRegs: [dst],
      });
    }
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    if (layout === "kshift") {
      const imm = readImm(cur, 1, false);
      if (typeof imm !== "number") return imm;
      return readableInsn(offset, cur, opClass, {
        opName: name,
        dstReg: dst,
        srcReg: src2,
        opWidth: 64,
        srcWidth: 64,
        readsRegs: [src2],
        writesRegs: [dst],
        immediate: imm,
        immediateU32: imm,
      });
    }
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src2,
      opWidth: 64,
      srcWidth: 64,
      readsRegs: [src2],
      writesRegs: [dst],
    });
  }

  if (layout === "cmp_to_mask" || layout === "cmp_to_mask_noimm") {
    const ms = resolveMemSpec(name, form.bcstElem, form.tupleDisp !== undefined ? form.tupleDisp : memBytes);
    if (ms.ok === false) return ms;
    const op0r = readModRM(cur, p, ms.width, "read", ms.dispScale);
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if ((op0.reg & 7) !== op0.reg || st.rexR2) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} names a mask register from k0 to k7`);
    }
    let imm: number | null = null;
    if (layout === "cmp_to_mask") {
      const rawImm = readImm(cur, 1, false);
      if (typeof rawImm !== "number") return rawImm;
      imm = rawImm;
    }
    const dst = maskName(op0.reg & 7);
    const src1 = vecReg(st.vvvv, ll);
    const src2 = op0.mod === 3 ? vecReg(evexRmIdx(op0.rm, op0.mod), ll) : null;
    const reads: string[] = [src1];
    if (src2 !== null) reads.push(src2);
    if (st.aaa !== 0) reads.push(maskName(st.aaa));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      opWidth: 64,
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: [dst],
      immediate: imm,
      immediateU32: imm === null ? undefined : imm,
      memAccess: op0.mem === null ? [] : [op0.mem],
      evexMask: evexMaskVal,
      evexZeroing: evexZeroingVal,
      evexBroadcast: ms.broadcast ? true : undefined,
    });
  }

  if (layout === "mov_to_mask") {
    // vpmov*2m names a vector register as its source and carries no vvvv operand.
    if (st.vvvv !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} carries no third operand`);
    }
    if (!need(cur, 1)) {
      return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    }
    if (((cur.bytes[cur.pos] as number) >> 6) !== 3) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} requires a register source`);
    }
    const op0r = readModRM(cur, p, memBytes, "read", tupleScale(st, memBytes));
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if ((op0.reg & 7) !== op0.reg || st.rexR2) {
      return failure("opcode-not-allowed", offset, cur.bytes, `${name} names a mask register from k0 to k7`);
    }
    const dst = maskName(op0.reg & 7);
    const src = op0.mod === 3 ? vecReg(evexRmIdx(op0.rm, op0.mod), ll) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(src);
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, opClass, {
      opName: name,
      dstReg: dst,
      srcReg: src,
      opWidth: 64,
      srcWidth: ll,
      readsRegs: reads,
      writesRegs: [dst],
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }

  return failure("opcode-not-allowed", offset, cur.bytes, `the ${name} layout is not implemented`);
}

function decodeVex2(cur: Cursor, offset: number): DecodedInsn | DecodeFailure {
  if (!need(cur, 1)) {
    return failure("undecodable", offset, cur.bytes, "truncated VEX2 prefix");
  }
  const p1 = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  const st: VecState = {
    map: 1,
    pp: p1 & 3,
    w: false,
    ll: ((p1 >> 2) & 1) !== 0 ? 256 : 128,
    vvvv: ~(p1 >> 3) & 0xf,
    rexR: ((p1 >> 7) & 1) === 0,
    rexX: false,
    rexB: false,
    rexR2: false,
    evex: false,
    aaa: 0,
    zeroing: false,
    broadcast: false,
  };
  return decodeVectorForm(cur, offset, st);
}

function decodeVex3(cur: Cursor, offset: number): DecodedInsn | DecodeFailure {
  if (!need(cur, 2)) {
    return failure("undecodable", offset, cur.bytes, "truncated VEX3 prefix");
  }
  const p0 = cur.bytes[cur.pos] as number;
  const p1 = cur.bytes[cur.pos + 1] as number;
  cur.pos += 2;
  const map = p0 & 0x1f;
  if (map !== 1 && map !== 2 && map !== 3) {
    return failure("opcode-not-allowed", offset, cur.bytes, `VEX opcode map ${map} is not a map this decoder knows`);
  }
  const st: VecState = {
    map,
    pp: p1 & 3,
    w: ((p1 >> 7) & 1) !== 0,
    ll: ((p1 >> 2) & 1) !== 0 ? 256 : 128,
    vvvv: ~(p1 >> 3) & 0xf,
    rexR: ((p0 >> 7) & 1) === 0,
    rexX: ((p0 >> 6) & 1) === 0,
    rexB: ((p0 >> 5) & 1) === 0,
    rexR2: false,
    evex: false,
    aaa: 0,
    zeroing: false,
    broadcast: false,
  };
  return decodeVectorForm(cur, offset, st);
}

function decodeEvex(cur: Cursor, offset: number): DecodedInsn | DecodeFailure {
  if (!need(cur, 3)) {
    return failure("undecodable", offset, cur.bytes, "truncated EVEX prefix");
  }
  const p0 = cur.bytes[cur.pos] as number;
  const p1 = cur.bytes[cur.pos + 1] as number;
  const p2 = cur.bytes[cur.pos + 2] as number;
  cur.pos += 3;
  if (((p0 >> 2) & 3) !== 0) {
    return failure("opcode-not-allowed", offset, cur.bytes, "the reserved EVEX P0 bits are not clear");
  }
  if (((p1 >> 2) & 1) !== 1) {
    return failure("opcode-not-allowed", offset, cur.bytes, "the reserved EVEX P1 bit is not set");
  }
  const map = p0 & 3;
  if (map === 0) {
    return failure("opcode-not-allowed", offset, cur.bytes, "EVEX opcode map 0 is not a map this decoder knows");
  }
  const llField = (p2 >> 5) & 3;
  if (llField === 3) {
    return failure("opcode-not-allowed", offset, cur.bytes, "the EVEX rounding vector length is not a form this decoder knows");
  }
  const broadcast = ((p2 >> 4) & 1) !== 0;
  const aaa = p2 & 7;
  const zeroing = ((p2 >> 7) & 1) !== 0;
  if (zeroing && aaa === 0) {
    return failure("opcode-not-allowed", offset, cur.bytes, "EVEX zeroing masking with k0 is architecturally undefined");
  }
  const rexR2 = ((p0 >> 4) & 1) === 0;
  const v2 = ((p2 >> 3) & 1) === 0;
  const st: VecState = {
    map,
    pp: p1 & 3,
    w: ((p1 >> 7) & 1) !== 0,
    ll: llField === 2 ? 512 : llField === 1 ? 256 : 128,
    vvvv: (~(p1 >> 3) & 0xf) | (v2 ? 16 : 0),
    rexR: ((p0 >> 7) & 1) === 0,
    rexX: ((p0 >> 6) & 1) === 0,
    rexB: ((p0 >> 5) & 1) === 0,
    rexR2,
    evex: true,
    aaa,
    zeroing,
    broadcast,
  };
  return decodeVectorForm(cur, offset, st);
}

/** The 66 0F 71/72/73 shift-by-immediate forms, whose r/m field is the destination. */
function decodeSseShiftImm(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op2: number,
): DecodedInsn | DecodeFailure {
  const op0r = readModRM(cur, pfx, 16, "readwrite");
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  const digit = op0.reg & 7;
  let opName: string | null = null;
  if (op2 === 0x71) {
    if (digit === 2) opName = "psrlw";
    else if (digit === 4) opName = "psraw";
    else if (digit === 6) opName = "psllw";
  } else if (op2 === 0x72) {
    if (digit === 2) opName = "psrld";
    else if (digit === 4) opName = "psrad";
    else if (digit === 6) opName = "pslld";
  } else if (op2 === 0x73) {
    if (digit === 2) opName = "psrlq";
    else if (digit === 3) opName = "psrldq";
    else if (digit === 6) opName = "psllq";
    else if (digit === 7) opName = "pslldq";
  }
  if (opName === null) {
    return failure("opcode-not-allowed", offset, cur.bytes, `group-${op2 === 0x71 ? 12 : op2 === 0x72 ? 13 : 14} /${digit} is not a form this decoder knows`);
  }
  if (op0.mod !== 3) {
    return failure("opcode-not-allowed", offset, cur.bytes, `${opName} requires a register operand`);
  }
  const imm = readImm(cur, 1, false);
  if (typeof imm !== "number") return imm;
  const dst = xmmName(op0.rm);
  return readableInsn(offset, cur, "sse_shift", {
    opName,
    dstReg: dst,
    opWidth: 128,
    srcWidth: 128,
    readsRegs: [dst],
    writesRegs: [dst],
    immediate: imm,
    immediateU32: imm,
  });
}

/** The 0F 38 three-byte map: SSSE3, SSE4.1, and SSE4.2 (`crc32` under `F2`, packed ops under `66`). */
function decodeThreeByteMap(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
): DecodedInsn | DecodeFailure {
  if (!need(cur, 1)) {
    return failure("undecodable", offset, cur.bytes, "truncated three-byte opcode");
  }
  const op3 = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  // SSE4.2 `crc32` (`F2 0F 38 F0` r/m8, `F2 0F 38 F1` r/m16|32|64)
  if (pfx.f2 && !pfx.f3 && (op3 === 0xf0 || op3 === 0xf1)) {
    if (op3 === 0xf0 && pfx.op16) {
      return failure("opcode-not-allowed", offset, cur.bytes, "66 prefix is not valid on crc32 r, r/m8");
    }
    if (pfx.op16 && pfx.rexW) {
      return failure("opcode-not-allowed", offset, cur.bytes, "a 66 prefix combined with REX.W is redundant");
    }
    const dstWidth: RegisterWidth = pfx.rexW ? 64 : 32;
    const srcWidth: RegisterWidth = op3 === 0xf0 ? 8 : pfx.rexW ? 64 : pfx.op16 ? 16 : 32;
    const op0r = readModRM(cur, pfx, widthBytes(srcWidth), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dest = regName(op0.reg, dstWidth, pfx.rexPresent);
    const src = op0.mod === 3 ? regName(op0.rm, srcWidth, pfx.rexPresent) : null;
    const reads: string[] = [normalizeReg(dest)];
    if (src !== null) {
      const c = normalizeReg(src);
      if (reads.indexOf(c) < 0) reads.push(c);
    }
    for (const r of memRegs(op0.mem)) {
      const c = normalizeReg(r);
      if (reads.indexOf(c) < 0) reads.push(c);
    }
    return readableInsn(offset, cur, "crc32", {
      opName: "crc32",
      dstReg: dest,
      srcReg: src,
      srcSubReg: src !== null ? subRegOf(src, srcWidth) : null,
      opWidth: dstWidth,
      srcWidth,
      readsRegs: reads,
      writesRegs: [normalizeReg(dest)],
      memAccess: op0.mem === null ? [] : [op0.mem],
      flagEffect: "none",
    });
  }
  // ADX `adcx` (`66 0F 38 F6 /r`) and `adox` (`F3 0F 38 F6 /r`), 32-bit or REX.W 64-bit
  if (op3 === 0xf6 && !pfx.f2 && ((pfx.op16 && !pfx.f3) || (pfx.f3 && !pfx.op16))) {
    const width: RegisterWidth = pfx.rexW ? 64 : 32;
    const op0r = readModRM(cur, pfx, widthBytes(width), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dest = regName(op0.reg, width, pfx.rexPresent);
    const src = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
    const reads: string[] = [normalizeReg(dest)];
    if (src !== null) {
      const c = normalizeReg(src);
      if (reads.indexOf(c) < 0) reads.push(c);
    }
    for (const r of memRegs(op0.mem)) {
      const c = normalizeReg(r);
      if (reads.indexOf(c) < 0) reads.push(c);
    }
    const name = pfx.op16 ? "adcx" : "adox";
    return readableInsn(offset, cur, "adx", {
      opName: name,
      dstReg: dest,
      srcReg: src,
      opWidth: width,
      srcWidth: width,
      readsRegs: reads,
      writesRegs: [normalizeReg(dest)],
      memAccess: op0.mem === null ? [] : [op0.mem],
      flagEffect: "clobber",
    });
  }
  if (pfx.op16 && !pfx.f2 && !pfx.f3 && !pfx.rexW) {
    if (op3 === 0x00) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "pshufb", 16, false, true, true, false, "none");
    if (op3 === 0x01) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "phaddw", 16, false, true, true, false, "none");
    if (op3 === 0x02) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "phaddd", 16, false, true, true, false, "none");
    if (op3 === 0x04) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmaddubsw", 16, false, true, true, false, "none");
    if (op3 === 0x05) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "phsubw", 16, false, true, true, false, "none");
    if (op3 === 0x06) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "phsubd", 16, false, true, true, false, "none");
    if (op3 === 0x08) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psignb", 16, false, true, true, false, "none");
    if (op3 === 0x09) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psignw", 16, false, true, true, false, "none");
    if (op3 === 0x0a) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "psignd", 16, false, true, true, false, "none");
    if (op3 === 0x0b) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmulhrsw", 16, false, true, true, false, "none");
    if (op3 === 0x10) {
      const insn = decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "pblendvb", 16, false, true, true, false, "none");
      if ("ok" in insn) return insn;
      if (insn.readsRegs.indexOf("xmm0") < 0) insn.readsRegs.push("xmm0");
      return insn;
    }
    if (op3 === 0x17) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "ptest", 16, false, true, false, false, "clobber");
    if (op3 === 0x1c) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pabsb", 16, false, false, true, false, "none");
    if (op3 === 0x1d) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pabsw", 16, false, false, true, false, "none");
    if (op3 === 0x1e) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pabsd", 16, false, false, true, false, "none");
    if (op3 === 0x20) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovsxbw", 8, false, false, true, false, "none");
    if (op3 === 0x21) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovsxbd", 4, false, false, true, false, "none");
    if (op3 === 0x22) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovsxbq", 2, false, false, true, false, "none");
    if (op3 === 0x23) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovsxwd", 8, false, false, true, false, "none");
    if (op3 === 0x24) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovsxwq", 4, false, false, true, false, "none");
    if (op3 === 0x25) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovsxdq", 8, false, false, true, false, "none");
    if (op3 === 0x29) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "pcmpeqq", 16, false, true, true, false, "none");
    if (op3 === 0x2b) return decodeSseXmmRm(cur, offset, pfx, "sse_pack", "packusdw", 16, false, true, true, false, "none");
    if (op3 === 0x30) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovzxbw", 8, false, false, true, false, "none");
    if (op3 === 0x31) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovzxbd", 4, false, false, true, false, "none");
    if (op3 === 0x32) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovzxbq", 2, false, false, true, false, "none");
    if (op3 === 0x33) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovzxwd", 8, false, false, true, false, "none");
    if (op3 === 0x34) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovzxwq", 4, false, false, true, false, "none");
    if (op3 === 0x35) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "pmovzxdq", 8, false, false, true, false, "none");
    if (op3 === 0x37) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "pcmpgtq", 16, false, true, true, false, "none");
    if (op3 === 0x38) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pminsb", 16, false, true, true, false, "none");
    if (op3 === 0x39) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pminsd", 16, false, true, true, false, "none");
    if (op3 === 0x3a) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pminuw", 16, false, true, true, false, "none");
    if (op3 === 0x3b) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pminud", 16, false, true, true, false, "none");
    if (op3 === 0x3c) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmaxsb", 16, false, true, true, false, "none");
    if (op3 === 0x3d) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmaxsd", 16, false, true, true, false, "none");
    if (op3 === 0x3e) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmaxuw", 16, false, true, true, false, "none");
    if (op3 === 0x3f) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmaxud", 16, false, true, true, false, "none");
    if (op3 === 0x40) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "pmulld", 16, false, true, true, false, "none");
    if (op3 === 0x41) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "phminposuw", 16, false, false, true, false, "none");
    // AES-NI (`66 0F 38 DB..DF`)
    if (op3 === 0xdb) return decodeSseXmmRm(cur, offset, pfx, "crypto", "aesimc", 16, false, false, true, false, "none");
    if (op3 === 0xdc) return decodeSseXmmRm(cur, offset, pfx, "crypto", "aesenc", 16, false, true, true, false, "none");
    if (op3 === 0xdd) return decodeSseXmmRm(cur, offset, pfx, "crypto", "aesenclast", 16, false, true, true, false, "none");
    if (op3 === 0xde) return decodeSseXmmRm(cur, offset, pfx, "crypto", "aesdec", 16, false, true, true, false, "none");
    if (op3 === 0xdf) return decodeSseXmmRm(cur, offset, pfx, "crypto", "aesdeclast", 16, false, true, true, false, "none");
  }
  if (!pfx.op16 && !pfx.f2 && !pfx.f3 && !pfx.rexW) {
    // SHA-NI (`NP 0F 38 C8..CD`); `sha256rnds2` implicitly reads `xmm0` for round message words.
    if (op3 === 0xc8) return decodeSseXmmRm(cur, offset, pfx, "crypto", "sha1nexte", 16, false, true, true, false, "none");
    if (op3 === 0xc9) return decodeSseXmmRm(cur, offset, pfx, "crypto", "sha1msg1", 16, false, true, true, false, "none");
    if (op3 === 0xca) return decodeSseXmmRm(cur, offset, pfx, "crypto", "sha1msg2", 16, false, true, true, false, "none");
    if (op3 === 0xcb) return decodeSseXmmRm(cur, offset, pfx, "crypto", "sha256rnds2", 16, false, true, true, false, "none", ["xmm0"]);
    if (op3 === 0xcc) return decodeSseXmmRm(cur, offset, pfx, "crypto", "sha256msg1", 16, false, true, true, false, "none");
    if (op3 === 0xcd) return decodeSseXmmRm(cur, offset, pfx, "crypto", "sha256msg2", 16, false, true, true, false, "none");
  }
  return failure(
    "undecodable",
    offset,
    cur.bytes,
    `three-byte opcode 0f 38 ${op3.toString(16)} is not a form this decoder knows`,
    "unimplemented-opcode",
  );
}

/** The 0F 3A three-byte map: SSSE3 `palignr`, SSE4.1 `round*`/`pblendw`/`pextr*`/`pinsr*`, PCLMULQDQ, AES-NI `aeskeygenassist`, and SHA-NI `sha1rnds4`. */
function decodeThreeByte3A(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
): DecodedInsn | DecodeFailure {
  if (!need(cur, 1)) {
    return failure("undecodable", offset, cur.bytes, "truncated three-byte opcode");
  }
  const op3 = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  if (pfx.op16 && !pfx.f2 && !pfx.f3) {
    if (op3 === 0x16) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_shuffle", pfx.rexW ? "pextrq" : "pextrd", gw, true, widthBytes(gw), false, false, true, true);
    }
    if (op3 === 0x22) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_shuffle", pfx.rexW ? "pinsrq" : "pinsrd", gw, false, widthBytes(gw), true, false, true);
    }
    if (!pfx.rexW) {
      if (op3 === 0x08) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "roundps", 16, false, false, true, true, "none");
      if (op3 === 0x09) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "roundpd", 16, false, false, true, true, "none");
      if (op3 === 0x0a) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "roundss", 4, false, true, true, true, "none");
      if (op3 === 0x0b) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "roundsd", 8, false, true, true, true, "none");
      if (op3 === 0x0e) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "pblendw", 16, false, true, true, true, "none");
      if (op3 === 0x0f) return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "palignr", 16, false, true, true, true, "none");
      if (op3 === 0x14) return decodeSseXmmGpr(cur, offset, pfx, "sse_shuffle", "pextrb", 32, true, 1, false, false, true, true);
      if (op3 === 0x15) return decodeSseXmmGpr(cur, offset, pfx, "sse_shuffle", "pextrw", 32, true, 2, false, false, true, true, true);
      if (op3 === 0x20) return decodeSseXmmGpr(cur, offset, pfx, "sse_shuffle", "pinsrb", 32, false, 1, true, false, true);
      if (op3 === 0x44) return decodeSseXmmRm(cur, offset, pfx, "crypto", "pclmulqdq", 16, false, true, true, true, "none");
      if (op3 === 0xdf) return decodeSseXmmRm(cur, offset, pfx, "crypto", "aeskeygenassist", 16, false, false, true, true, "none");
    }
  }
  if (!pfx.op16 && !pfx.f2 && !pfx.f3 && !pfx.rexW) {
    if (op3 === 0xcc) return decodeSseXmmRm(cur, offset, pfx, "crypto", "sha1rnds4", 16, false, true, true, true, "none");
  }
  return failure(
    "undecodable",
    offset,
    cur.bytes,
    `three-byte opcode 0f 3a ${op3.toString(16)} is not a form this decoder knows`,
    "unimplemented-opcode",
  );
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

  if (pfx.f2) {
    if (op2 === 0x38) {
      return decodeThreeByteMap(cur, offset, pfx);
    }
    if (pfx.op16) {
      return failure("opcode-not-allowed", offset, cur.bytes, "66 prefix is not allowed on f2 0f forms");
    }
    if (op2 === 0x10) {
      // movsd xmm, xmm preserves the upper 64 bits of dst, while movsd xmm, m64 zeros them.
      const isReg = need(cur, 1) && ((cur.bytes[cur.pos] as number) >> 6) === 3;
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movsd", 8, false, isReg, true, false, "none");
    }
    if (op2 === 0x11) {
      // movsd xmm, xmm preserves the upper 64 bits of dst (ModRM r/m), while movsd m64, xmm stores 8 bytes.
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "movsd", 8, true, true, true, false, "none");
    }
    if (op2 === 0x12) {
      return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "movddup", 8, false, false, true, false, "none");
    }
    if (op2 === 0x2a) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_cvt", "cvtsi2sd", gw, false, widthBytes(gw), true, false);
    }
    if (op2 === 0x2c || op2 === 0x2d) {
      const gw: RegisterWidth = pfx.rexW ? 64 : 32;
      return decodeSseXmmGpr(cur, offset, pfx, "sse_cvt", op2 === 0x2c ? "cvttsd2si" : "cvtsd2si", gw, true, 8, false, false);
    }
    if (op2 === 0x51) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "sqrtsd", 8, false, true, true, false, "none");
    if (op2 === 0x58) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "addsd", 8, false, true, true, false, "none");
    if (op2 === 0x59) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "mulsd", 8, false, true, true, false, "none");
    if (op2 === 0x5a) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtsd2ss", 8, false, true, true, false, "none");
    if (op2 === 0x5c) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "subsd", 8, false, true, true, false, "none");
    if (op2 === 0x5d) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "minsd", 8, false, true, true, false, "none");
    if (op2 === 0x5e) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "divsd", 8, false, true, true, false, "none");
    if (op2 === 0x5f) return decodeSseXmmRm(cur, offset, pfx, "sse_arith", "maxsd", 8, false, true, true, false, "none");
    if (op2 === 0x70) {
      return decodeSseXmmRm(cur, offset, pfx, "sse_shuffle", "pshuflw", 16, false, false, true, true, "none");
    }
    if (op2 === 0xc2) return decodeSseXmmRm(cur, offset, pfx, "sse_cmp", "cmpsd", 8, false, true, true, true, "none");
    if (op2 === 0xe6) return decodeSseXmmRm(cur, offset, pfx, "sse_cvt", "cvtpd2dq", 16, false, false, true, false, "none");
    if (op2 === 0xf0) {
      if (!need(cur, 1)) return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
      if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
        return failure("opcode-not-allowed", offset, cur.bytes, "lddqu requires a memory operand");
      }
      return decodeSseXmmRm(cur, offset, pfx, "sse_mov", "lddqu", 16, false, false, true, false, "none");
    }
    return failure(
      "undecodable",
      offset,
      cur.bytes,
      `two-byte opcode f2 0f ${op2.toString(16)} is not a form this decoder knows`,
      "unimplemented-opcode",
    );
  }

  if (op2 === 0x38) {
    return decodeThreeByteMap(cur, offset, pfx);
  }

  if (pfx.f3 && (op2 === 0xb8 || op2 === 0xbc || op2 === 0xbd)) {
    if (pfx.op16 && pfx.rexW) {
      return failure("opcode-not-allowed", offset, cur.bytes, "a 66 prefix combined with REX.W is redundant");
    }
    const bw = operandWidth(pfx);
    const op0r = readModRM(cur, pfx, widthBytes(bw), "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const dest = regName(op0.reg, bw, pfx.rexPresent);
    const src = op0.mod === 3 ? regName(op0.rm, bw, pfx.rexPresent) : null;
    const reads: string[] = [];
    if (src !== null) reads.push(normalizeReg(src));
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    const opName = op2 === 0xb8 ? "popcnt" : op2 === 0xbc ? "tzcnt" : "lzcnt";
    const opClass = op2 === 0xb8 ? "popcnt" : "bitscan";
    return readableInsn(offset, cur, opClass, {
      opName,
      dstReg: dest,
      srcReg: src,
      opWidth: bw,
      srcWidth: bw,
      readsRegs: reads,
      writesRegs: [normalizeReg(dest)],
      memAccess: op0.mem === null ? [] : [op0.mem],
      flagEffect: "clobber",
    });
  }

  const sse = decodeSseTwoByte(cur, offset, pfx, op2);
  if (sse !== null) {
    return sse;
  }
  if (op2 === 0x3a) {
    return decodeThreeByte3A(cur, offset, pfx);
  }
  if (pfx.op16 && pfx.rexW) {
    return failure("opcode-not-allowed", offset, cur.bytes, "a 66 prefix combined with REX.W is redundant");
  }
  const width = operandWidth(pfx);

  if (op2 === 0x1f) {
    // Multi-byte NOP (`0f 1f /0`, with optional 66/2e/REX padding prefixes up to 15 bytes).
    const op0r = readModRM(cur, pfx, widthBytes(width), "read");
    if (op0r.ok === false) return op0r;
    if ((op0r.op.reg & 7) !== 0) {
      return failure("opcode-not-allowed", offset, cur.bytes, `two-byte opcode 0f 1f /${op0r.op.reg & 7} is not a form this decoder knows`);
    }
    if (cur.pos - offset > 15) {
      return failure("opcode-not-allowed", offset, cur.bytes, "instruction exceeds 15-byte x86-64 limit");
    }
    return readableInsn(offset, cur, "nop", { opName: "nop" });
  }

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

  if (pfx.f2) {
    return failure(
      "undecodable",
      offset,
      cur.bytes,
      `two-byte opcode f2 0f ${op2.toString(16)} is not a form this decoder knows`,
      "unimplemented-opcode",
    );
  }

  // Memory fences: canonical `0f ae e8` (lfence), `0f ae f0` (mfence), `0f ae f8` (sfence).
  if (op2 === 0xae) {
    if (pfx.op16 || pfx.f2 || pfx.f3 || pfx.rexPresent || pfx.lockPrefix) {
      return failure("opcode-not-allowed", offset, cur.bytes, "memory fence takes no prefix");
    }
    if (!need(cur, 1)) {
      return failure("undecodable", offset, cur.bytes, "truncated fence encoding");
    }
    const modrm = cur.bytes[cur.pos] as number;
    let fenceName = "";
    if (modrm === 0xe8) fenceName = "lfence";
    else if (modrm === 0xf0) fenceName = "mfence";
    else if (modrm === 0xf8) fenceName = "sfence";
    else {
      return failure(
        "opcode-not-allowed",
        offset,
        cur.bytes,
        `two-byte opcode 0f ae ${modrm.toString(16)} is not a form this decoder knows`,
      );
    }
    cur.pos += 1;
    return readableInsn(offset, cur, "barrier", { opName: fenceName, flagEffect: "none" });
  }

  // cpuid reads eax and ecx and writes all four general registers, and xgetbv reads ecx
  // and writes eax and edx. Neither names an operand; the frozen profile refuses both.
  if (op2 === 0xa2) {
    if (pfx.op16 || pfx.rexPresent) {
      return failure("opcode-not-allowed", offset, cur.bytes, "cpuid takes no prefix");
    }
    return readableInsn(offset, cur, "cpuid", {
      readsRegs: ["rax", "rcx"],
      writesRegs: ["rax", "rbx", "rcx", "rdx"],
      flagEffect: "none",
    });
  }
  if (op2 === 0x01) {
    if (!need(cur, 1)) {
      return failure("undecodable", offset, cur.bytes, "truncated ModRM byte");
    }
    if ((cur.bytes[cur.pos] as number) !== 0xd0) {
      return failure("opcode-not-allowed", offset, cur.bytes, "group-7 /0 is not a form this decoder knows");
    }
    if (pfx.op16 || pfx.rexPresent) {
      return failure("opcode-not-allowed", offset, cur.bytes, "xgetbv takes no prefix");
    }
    cur.pos += 1;
    return readableInsn(offset, cur, "xgetbv", {
      readsRegs: ["rcx"],
      writesRegs: ["rax", "rdx"],
      flagEffect: "none",
    });
  }
  if (op2 >= 0xc8 && op2 <= 0xcf) {
    if (pfx.op16) {
      return failure("opcode-not-allowed", offset, cur.bytes, "bswap has no 16-bit form in 64-bit mode");
    }
    const regWidth: RegisterWidth = pfx.rexW ? 64 : 32;
    const reg = regName((op2 & 7) + (pfx.rexB ? 8 : 0), regWidth, pfx.rexPresent);
    return readableInsn(offset, cur, "bswap", {
      dstReg: reg,
      opWidth: regWidth,
      readsRegs: [normalizeReg(reg)],
      writesRegs: [normalizeReg(reg)],
    });
  }
  if (op2 === 0xbc || op2 === 0xbd) {
    return decodeBitScan(cur, offset, pfx, op2);
  }
  if (op2 === 0xa4 || op2 === 0xa5 || op2 === 0xac || op2 === 0xad) {
    const isRight = op2 === 0xac || op2 === 0xad;
    const isImm = op2 === 0xa4 || op2 === 0xac;
    const width = operandWidth(pfx);
    const op0r = readModRM(cur, pfx, widthBytes(width), "readwrite");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    let imm: number | null = null;
    if (isImm) {
      const got = readImm(cur, 1, false);
      if (typeof got !== "number") return got;
      imm = got;
    }
    const src = regName(op0.reg, width, pfx.rexPresent);
    const dst = op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null;
    const reads: string[] = [normalizeReg(src)];
    const writes: string[] = [];
    if (dst !== null) {
      reads.push(normalizeReg(dst));
      writes.push(normalizeReg(dst));
    }
    if (!isImm) reads.push("rcx");
    for (const r of memRegs(op0.mem)) reads.push(normalizeReg(r));
    return readableInsn(offset, cur, "shift_double", {
      opName: isRight ? "shrd" : "shld",
      opWidth: width,
      srcWidth: width,
      dstReg: dst,
      srcReg: src,
      dstSubReg: dst !== null ? subRegOf(dst, width) : null,
      srcSubReg: subRegOf(src, width),
      immediate: imm,
      shiftCountKind: isImm ? "imm" : "reg",
      readsRegs: reads,
      writesRegs: writes,
      flagEffect: "clobber",
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }
  if (op2 === 0xa3 || op2 === 0xab || op2 === 0xb3 || op2 === 0xbb) {
    return withLock(decodeBitTest(cur, offset, pfx, op2, pfx.lockPrefix), offset, cur, pfx.lockPrefix);
  }
  if (op2 === 0xba) {
    return withLock(decodeBitTestImm(cur, offset, pfx, op2, pfx.lockPrefix), offset, cur, pfx.lockPrefix);
  }
  if (op2 === 0xc0 || op2 === 0xc1 || op2 === 0xb0 || op2 === 0xb1) {
    return decodeXaddCmpxchg(cur, offset, pfx, op2);
  }
  if (op2 === 0xc7) {
    return decodeCmpxchg16b(cur, offset, pfx);
  }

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
      condition: CONDITIONS[op2 & 0x0f] as string,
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
      condition: CONDITIONS[op2 & 0x0f] as string,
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
  const isRotate = group === 0 || group === 1 || group === 2 || group === 3;
  if (group !== 4 && group !== 5 && group !== 7 && !isRotate) {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `shift group /${group} is not part of the v1 leaf allowlist (only shl, shr, sar, rol, ror, rcl, rcr)`,
    );
  }

  const immForm = op === 0xc0 || op === 0xc1;
  let count = 1;
  if (immForm) {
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

  const name =
    group === 0
      ? "rol"
      : group === 1
        ? "ror"
        : group === 2
          ? "rcl"
          : group === 3
            ? "rcr"
            : group === 4
              ? "shl"
              : group === 5
                ? "shr"
                : "sar";
  return readableInsn(offset, cur, isRotate ? "rotate" : "shift", {
    opName: name,
    dstReg: dest,
    readsRegs: reads,
    writesRegs: writes,
    // A rotate states its count only when the count is encoded as an immediate byte. The
    // implicit count of one and the count in cl stay implicit, as the outside decoder
    // reads them. `shiftCountKind` keeps all three forms distinct for downstream passes.
    immediate: isRotate ? (immForm ? count : null) : count === -1 ? null : count,
    immediateU32: isRotate && immForm ? count : undefined,
    shiftCountKind: immForm ? "imm" : count === -1 ? "reg" : "one",
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeGroup1(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op: number,
  locked: boolean = false,
): DecodedInsn | DecodeFailure {
  const byteOp = op === 0x80;
  const width: RegisterWidth = byteOp ? 8 : operandWidth(pfx);
  const op0r = readModRM(cur, pfx, widthBytes(width), "readwrite");
  if (op0r.ok === false) return op0r;
    const op0 = op0r.op;

  const group = op0.reg & 7;
  let name = "";
  if (group === 0) name = "add";
  else if (group === 1) name = "or";
  else if (group === 2) name = "adc";
  else if (group === 3) name = "sbb";
  else if (group === 4) name = "and";
  else if (group === 5) name = "sub";
  else if (group === 6) name = "xor";
  else if (group === 7) name = "cmp";
  else {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
      `group-1 /${group} is not part of the v1 leaf allowlist`,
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
  return readableInsn(offset, cur, name === "cmp" ? "cmp" : name === "adc" ? "adc" : name === "sbb" ? "sbb" : "alu", {
    opName: name,
    dstReg: op0.mod === 3 ? regName(op0.rm, width, pfx.rexPresent) : null,
    srcReg: null,
    lockPrefix: locked,
    readsRegs: reads,
    writesRegs: writes,
    immediate: imm,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

function decodeGroup3(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op: number,
  locked: boolean = false,
): DecodedInsn | DecodeFailure {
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
      lockPrefix: locked,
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
      lockPrefix: locked,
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
      srcSubReg: source !== null ? subRegOf(source, width) : null,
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

function decodeIncDec(
  cur: Cursor,
  offset: number,
  pfx: PrefixState,
  op: number,
  locked: boolean = false,
): DecodedInsn | DecodeFailure {
  const byteOp = op === 0xfe;
  if (!byteOp && cur.pos < cur.bytes.length && (((cur.bytes[cur.pos] as number) >> 3) & 7) === 2) {
    if (locked || pfx.op16) {
      return failure(
        "opcode-not-allowed",
        offset,
        cur.bytes,
        "group-5 /2 (indirect call) with lock or 16-bit prefix is not allowed",
      );
    }
    const op0r = readModRM(cur, pfx, 8, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const targetReg = op0.mod === 3 ? regName(op0.rm, 64, pfx.rexPresent) : null;
    const reads = memRegs(op0.mem).map(normalizeReg);
    if (targetReg !== null) {
      reads.push(normalizeReg(targetReg));
    }
    return readableInsn(offset, cur, "call_indirect", {
      opName: "call",
      opWidth: 64,
      srcWidth: 64,
      srcReg: targetReg,
      readsRegs: reads,
      writesRegs: [],
      branchKind: "call",
      branchTarget: null,
      memAccess: op0.mem === null ? [] : [op0.mem],
    });
  }
  if (!byteOp && cur.pos < cur.bytes.length && (((cur.bytes[cur.pos] as number) >> 3) & 7) === 4) {
    if (locked || pfx.op16) {
      return failure(
        "opcode-not-allowed",
        offset,
        cur.bytes,
        "group-5 /4 (indirect jmp) with lock or 16-bit prefix is not allowed",
      );
    }
    const op0r = readModRM(cur, pfx, 8, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const targetReg = op0.mod === 3 ? regName(op0.rm, 64, pfx.rexPresent) : null;
    const reads = memRegs(op0.mem).map(normalizeReg);
    if (targetReg !== null) {
      reads.push(normalizeReg(targetReg));
    }
    return readableInsn(offset, cur, "jmp_indirect", {
      opName: "jmp",
      opWidth: 64,
      srcWidth: 64,
      srcReg: targetReg,
      readsRegs: reads,
      writesRegs: [],
      branchKind: "jmp",
      branchTarget: null,
      memAccess: op0.mem === null ? [] : [op0.mem],
      terminates: true,
    });
  }
  if (!byteOp && cur.pos < cur.bytes.length && (((cur.bytes[cur.pos] as number) >> 3) & 7) === 6) {
    if (locked || pfx.op16) {
      return failure(
        "opcode-not-allowed",
        offset,
        cur.bytes,
        "group-5 /6 (push) with lock or 16-bit prefix is not allowed",
      );
    }
    const op0r = readModRM(cur, pfx, 8, "read");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    const reads = memRegs(op0.mem).map(normalizeReg);
    if (op0.mod === 3) {
      reads.push(normalizeReg(regName(op0.rm, 64, pfx.rexPresent)));
    }
    const stackWrite: MemAccess = {
      kind: "write",
      base: "rsp",
      index: null,
      scale: 1,
      disp: -8,
      width: 8,
      ripRelative: false,
    };
    return readableInsn(offset, cur, "push", {
      opName: "push",
      opWidth: 64,
      readsRegs: reads,
      stackDelta: -8,
      memAccess: op0.mem === null ? [stackWrite] : [op0.mem, stackWrite],
    });
  }
  const opWidth: RegisterWidth = byteOp ? 8 : operandWidth(pfx);
  const op0r = readModRM(cur, pfx, widthBytes(opWidth), "readwrite");
  if (op0r.ok === false) return op0r;
  const op0 = op0r.op;
  const group = op0.reg & 7;
  if (group !== 0 && group !== 1) {
    return failure(
      "opcode-not-allowed",
      offset,
      cur.bytes,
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
    lockPrefix: locked,
    readsRegs: reads,
    writesRegs: writes,
    memAccess: op0.mem === null ? [] : [op0.mem],
  });
}

export function decodeOne(bytes: readonly number[], offset: number): DecodedInsn | DecodeFailure {
  const cur: Cursor = { bytes, pos: offset };
  const pfx: PrefixState = {
    rexPresent: false,
    rexW: false,
    rexR: false,
    rexX: false,
    rexB: false,
    op16: false,
    f3: false,
    f2: false,
    lockPrefix: false,
  };

  // Prefixes.
  while (true) {
    if (!need(cur, 1)) {
      return failure("undecodable", offset, bytes, "truncated instruction");
    }
    const byte = bytes[cur.pos] as number;
    if (byte === 0x66) {
      if (pfx.rexPresent) {
        return failure("opcode-not-allowed", offset, bytes, "a 66 prefix after REX is not a valid encoding");
      }
      if (cur.pos - offset >= 14) {
        return failure("opcode-not-allowed", offset, bytes, "instruction exceeds 15-byte x86-64 limit");
      }
      if (pfx.op16) {
        pfx.extraOp16 = true;
      } else {
        pfx.op16 = true;
      }
      cur.pos += 1;
      continue;
    }
    if (byte === 0x2e) {
      if (pfx.rexPresent || pfx.f3 || pfx.f2 || pfx.lockPrefix) {
        return failure("opcode-not-allowed", offset, bytes, "segment prefixes are not allowed");
      }
      if (cur.pos - offset >= 14) {
        return failure("opcode-not-allowed", offset, bytes, "instruction exceeds 15-byte x86-64 limit");
      }
      pfx.csSeg = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0xf3) {
      if (pfx.f3 || pfx.f2 || pfx.rexPresent) {
        return failure("opcode-not-allowed", offset, bytes, "the f3 prefix is repeated or follows REX");
      }
      pfx.f3 = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0xf2) {
      if (pfx.f2 || pfx.f3 || pfx.rexPresent) {
        return failure("opcode-not-allowed", offset, bytes, "the f2 prefix is repeated or follows REX");
      }
      pfx.f2 = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0xf0) {
      if (pfx.lockPrefix || pfx.rexPresent) {
        return failure("opcode-not-allowed", offset, bytes, "the lock prefix is repeated or follows REX");
      }
      pfx.lockPrefix = true;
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
    if (byte === 0x67) {
      if (pfx.addr32 || pfx.rexPresent || pfx.f3 || pfx.f2 || pfx.lockPrefix || pfx.csSeg) {
        return refuse(cur, offset, "67");
      }
      pfx.addr32 = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0x64 || byte === 0x65) {
      if (pfx.segPrefix !== undefined || pfx.rexPresent || pfx.csSeg) {
        return failure("opcode-not-allowed", offset, bytes, "segment prefixes are not allowed");
      }
      if (cur.pos - offset >= 14) {
        return failure("opcode-not-allowed", offset, bytes, "instruction exceeds 15-byte x86-64 limit");
      }
      pfx.segPrefix = byte === 0x64 ? "fs" : "gs";
      cur.pos += 1;
      continue;
    }
    if (byte === 0x3e) {
      if (pfx.notrack || pfx.rexPresent || pfx.csSeg || pfx.segPrefix !== undefined || pfx.lockPrefix) {
        return failure("opcode-not-allowed", offset, bytes, "segment prefixes are not allowed");
      }
      if (cur.pos - offset >= 14) {
        return failure("opcode-not-allowed", offset, bytes, "instruction exceeds 15-byte x86-64 limit");
      }
      pfx.notrack = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0x26 || byte === 0x36) {
      return failure("opcode-not-allowed", offset, bytes, "segment prefixes are not allowed");
    }
    break;
  }

  const op = bytes[cur.pos] as number;
  cur.pos += 1;

  // CET `notrack` (0x3e) prefix is accepted only on indirect call (`ff /2`) and indirect jmp (`ff /4`).
  if (pfx.notrack) {
    const modrm = cur.pos < bytes.length ? (bytes[cur.pos] as number) : -1;
    const regField = modrm >= 0 ? ((modrm >> 3) & 7) : -1;
    if (op !== 0xff || (regField !== 2 && regField !== 4)) {
      return failure("opcode-not-allowed", offset, bytes, "segment prefixes are not allowed");
    }
  }

  // Repeated 66 and CS (2e) prefixes are accepted only on canonical multi-byte NOP (`0f 1f`).
  if ((pfx.extraOp16 || pfx.csSeg) && !(op === 0x0f && cur.pos < bytes.length && bytes[cur.pos] === 0x1f)) {
    return failure(
      "opcode-not-allowed",
      offset,
      bytes,
      pfx.extraOp16 ? "redundant operand-size prefix" : "segment prefixes are not allowed",
    );
  }
  // 0x67 address-size override is decoded only on `lea` (0x8d); policy still refuses it.
  if (pfx.addr32 && op !== 0x8d) {
    return failure("opcode-not-allowed", offset, bytes, "address-size overrides are not allowed");
  }
  // `f3 66` / `66 f3` is accepted only on 16-bit string forms (`rep movsw/cmpsw/stosw/lodsw/scasw`)
  // and 16-bit `popcnt`/`tzcnt`/`lzcnt` (`0f b8/bc/bd`).
  const is16BitBitCount =
    op === 0x0f &&
    cur.pos < bytes.length &&
    (bytes[cur.pos] === 0xb8 || bytes[cur.pos] === 0xbc || bytes[cur.pos] === 0xbd);
  if (pfx.f3 && pfx.op16 && !(is16BitBitCount || op === 0xa5 || op === 0xa7 || op === 0xab || op === 0xad || op === 0xaf)) {
    return failure("opcode-not-allowed", offset, bytes, "redundant operand-size prefix");
  }

  // The VEX and EVEX encodings carry their own prefix fields and admit no legacy prefix
  // or REX byte before them.
  if (op === 0xc5 || op === 0xc4 || op === 0x62) {
    if (pfx.op16 || pfx.f3 || pfx.f2 || pfx.rexPresent || pfx.lockPrefix) {
      return failure(
        "opcode-not-allowed",
        offset,
        bytes,
        "a legacy prefix or REX byte before a VEX or EVEX encoding is not valid",
      );
    }
    if (op === 0xc5) return decodeVex2(cur, offset);
    if (op === 0xc4) return decodeVex3(cur, offset);
    return decodeEvex(cur, offset);
  }

  if (op === 0x0f) {
    return withLock(decodeTwoByte(cur, offset, pfx), offset, cur, pfx.lockPrefix);
  }
  if (pfx.lockPrefix && (pfx.f3 || pfx.f2)) {
    return failure(
      "opcode-not-allowed",
      offset,
      bytes,
      "a lock prefix is not valid with a rep prefix",
    );
  }
  if (pfx.f3 || pfx.f2) {
    return decodeRepString(cur, offset, pfx, op);
  }
  if (pfx.lockPrefix) {
    return decodeLocked(cur, offset, pfx, op);
  }
  const width = operandWidth(pfx);
  if (pfx.op16 && pfx.rexW) {
    return failure("opcode-not-allowed", offset, bytes, "a 66 prefix combined with REX.W is redundant");
  }

  if (op === 0x82) return refuse(cur, offset, "82");
  if (op === 0xf4) return refuse(cur, offset, "f4");
  if (op === 0xcd) return refuse(cur, offset, "cd");

  if (op === 0xf5 || op === 0xf8 || op === 0xf9 || op === 0xfc || op === 0xfd) {
    // cmc, clc, stc, cld, and std name no operand and touch only the flags.
    if (pfx.op16 || pfx.rexPresent) {
      return failure("opcode-not-allowed", offset, bytes, "a flag instruction takes no prefix");
    }
    const name = op === 0xf5 ? "cmc" : op === 0xf8 ? "clc" : op === 0xf9 ? "stc" : op === 0xfc ? "cld" : "std";
    return readableInsn(offset, cur, "flags", { opName: name, flagEffect: "clobber" });
  }

  if (op === 0x9c || op === 0x9d) {
    if (pfx.op16 || pfx.rexPresent) {
      return failure("opcode-not-allowed", offset, bytes, "pushfq/popfq takes no prefix");
    }
    const isPush = op === 0x9c;
    return readableInsn(offset, cur, "flags", {
      opName: isPush ? "pushfq" : "popfq",
      opWidth: 64,
      readsRegs: ["rsp"],
      writesRegs: ["rsp"],
      stackDelta: isPush ? -8 : 8,
      flagEffect: isPush ? "none" : "clobber",
      memAccess: [
        {
          kind: isPush ? "write" : "read",
          base: "rsp",
          index: null,
          scale: 1,
          disp: isPush ? -8 : 0,
          width: 8,
          ripRelative: false,
        },
      ],
    });
  }

  if (
    op === 0xa4 || op === 0xa5 || op === 0xa6 || op === 0xa7 ||
    op === 0xaa || op === 0xab || op === 0xac || op === 0xad ||
    op === 0xae || op === 0xaf
  ) {
    const byteOp = op === 0xa4 || op === 0xa6 || op === 0xaa || op === 0xac || op === 0xae;
    const sWidth: RegisterWidth = byteOp ? 8 : width;
    const suffix = sWidth === 8 ? "b" : sWidth === 16 ? "w" : sWidth === 32 ? "d" : "q";
    const isCmp = op === 0xa6 || op === 0xa7 || op === 0xae || op === 0xaf;
    let name = "";
    let reads: string[] = [];
    let writes: string[] = [];
    if (op === 0xa4 || op === 0xa5) {
      name = "movs" + suffix;
      reads = ["rsi", "rdi"];
      writes = ["rsi", "rdi"];
    } else if (op === 0xa6 || op === 0xa7) {
      name = "cmps" + suffix;
      reads = ["rsi", "rdi"];
      writes = ["rsi", "rdi"];
    } else if (op === 0xaa || op === 0xab) {
      name = "stos" + suffix;
      reads = ["rax", "rdi"];
      writes = ["rdi"];
    } else if (op === 0xac || op === 0xad) {
      name = "lods" + suffix;
      reads = ["rsi"];
      writes = ["rax", "rsi"];
    } else {
      name = "scas" + suffix;
      reads = ["rax", "rdi"];
      writes = ["rdi"];
    }
    return readableInsn(offset, cur, "string", {
      opName: name,
      opWidth: sWidth,
      readsRegs: reads,
      writesRegs: writes,
      flagEffect: isCmp ? "clobber" : "none",
    });
  }

  const family = op & 0xf8;
  const form = op & 7;
  if (form <= 5) {
    if (family === 0x00) return decodeAlu(cur, offset, pfx, op, "add");
    if (family === 0x08) return decodeAlu(cur, offset, pfx, op, "or");
    if (family === 0x10) return decodeAlu(cur, offset, pfx, op, "adc");
    if (family === 0x18) return decodeAlu(cur, offset, pfx, op, "sbb");
    if (family === 0x20) return decodeAlu(cur, offset, pfx, op, "and");
    if (family === 0x28) return decodeAlu(cur, offset, pfx, op, "sub");
    if (family === 0x30) return decodeAlu(cur, offset, pfx, op, "xor");
    if (family === 0x38) return decodeAlu(cur, offset, pfx, op, "cmp");
  }

  if (op === 0x68 || op === 0x6a) {
    if (pfx.op16 || pfx.rexPresent) {
      return failure("opcode-not-allowed", offset, bytes, "push immediate takes no 16-bit or REX prefix");
    }
    const imm = readImm(cur, op === 0x6a ? 1 : 4, true);
    if (typeof imm !== "number") return imm;
    return readableInsn(offset, cur, "push", {
      opName: "push",
      opWidth: 64,
      immediate: imm,
      stackDelta: -8,
      memAccess: [{ kind: "write", base: "rsp", index: null, scale: 1, disp: -8, width: 8, ripRelative: false }],
    });
  }

  if (op === 0x8f) {
    if (pfx.op16) {
      return failure("opcode-not-allowed", offset, bytes, "a 16-bit pop is not allowed");
    }
    const op0r = readModRM(cur, pfx, 8, "write");
    if (op0r.ok === false) return op0r;
    const op0 = op0r.op;
    if ((op0.reg & 7) !== 0) {
      return failure("opcode-not-allowed", offset, bytes, `opcode 8f /${op0.reg & 7} is not a form this decoder knows`);
    }
    const dest = op0.mod === 3 ? regName(op0.rm, 64, pfx.rexPresent) : null;
    const reads = memRegs(op0.mem).map(normalizeReg);
    const writes = dest === null ? [] : [normalizeReg(dest)];
    const stackRead: MemAccess = {
      kind: "read",
      base: "rsp",
      index: null,
      scale: 1,
      disp: 0,
      width: 8,
      ripRelative: false,
    };
    return readableInsn(offset, cur, "pop", {
      opName: "pop",
      dstReg: dest,
      opWidth: 64,
      readsRegs: reads,
      writesRegs: writes,
      stackDelta: 8,
      memAccess: op0.mem === null ? [stackRead] : [op0.mem, stackRead],
    });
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
      addr32: pfx.addr32 === true ? true : undefined,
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
    const reads: string[] = [];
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

  if (op >= 0x91 && op <= 0x97) {
    const opWidth = width;
    const other = regName((op & 7) + (pfx.rexB ? 8 : 0), opWidth, pfx.rexPresent);
    const acc = regName(0, opWidth, pfx.rexPresent);
    return readableInsn(offset, cur, "xchg", {
      opName: "xchg",
      dstReg: other,
      srcReg: acc,
      opWidth,
      readsRegs: [normalizeReg(other), normalizeReg(acc)],
      writesRegs: [normalizeReg(other), normalizeReg(acc)],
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

  if (op === 0x98) {
    // cbw, cwde and cdqe sign-extend al->ax, ax->eax, or eax->rax.
    const opWidth = width;
    const opName = pfx.rexW ? "cdqe" : pfx.op16 ? "cbw" : "cwde";
    return readableInsn(offset, cur, "cbw", {
      opName,
      opWidth,
      readsRegs: [normalizeReg(regName(0, opWidth, pfx.rexPresent))],
      writesRegs: [regName(0, opWidth, pfx.rexPresent)],
    });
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
    let immediateLo: number | null = null;
    let immediateHi: number | null = null;
    if (immWidth === 8) {
      // A 64-bit immediate is stated in `immediate` only when a double holds it exactly,
      // which is every value in the safe-integer range. Read the two halves, sign-extend,
      // and leave `immediate` null rather than rounded outside it, while unconditionally
      // preserving the exact 64-bit bitvector in `(immediateLo, immediateHi)`.
      const low32 = readUIntLE(cur.bytes, immStart, 4) as number;
      const high32 = readUIntLE(cur.bytes, immStart + 4, 4) as number;
      const value =
        high32 < 0x80000000
          ? high32 * 4294967296 + low32
          : (high32 - 4294967296) * 4294967296 + low32;
      immediate = Number.isSafeInteger(value) ? value : null;
      u32 = high32 === 0 ? low32 : null;
      immediateLo = low32 >>> 0;
      immediateHi = high32 >>> 0;
    }
    return readableInsn(offset, cur, "mov", {
      dstReg: dest,
      opWidth: width,
      writesRegs: [normalizeReg(dest)],
      immediate,
      immediateU32: u32,
      immediateLo,
      immediateHi,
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

  if (op === 0xc9) {
    if (pfx.op16 || pfx.f2 || pfx.f3 || pfx.lockPrefix) {
      return failure("opcode-not-allowed", offset, bytes, "leave does not accept operand-size, rep, or lock prefixes");
    }
    return readableInsn(offset, cur, "leave", {
      opName: "leave",
      opWidth: 64,
      readsRegs: ["rbp"],
      writesRegs: ["rsp", "rbp"],
      memAccess: [
        {
          kind: "read",
          base: "rbp",
          index: null,
          scale: 1,
          disp: 0,
          width: 8,
          ripRelative: false,
        },
      ],
    });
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
      readsRegs: memRegs(op0.mem).map(normalizeReg),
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
    return decodeIncDec(cur, offset, pfx, op);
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
    if (byte === 0x66 || byte === 0xf3 || byte === 0xf2 || byte === 0xf0) {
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
    const hasF2 = hasPrefixBefore(bytes, opcodeAt, insnStart, 0xf2);
    const hasF3 = hasPrefixBefore(bytes, opcodeAt, insnStart, 0xf3);
    if (hasF2) {
      if (op2 === 0x38) {
        const op3 = opcodeAt + 2 < bytes.length ? (bytes[opcodeAt + 2] as number) : -1;
        if (op3 === 0xf0) return shape(true, true, false, true, false, true, false, false);
        if (op3 === 0xf1) return shape(true, true, false, true, false, false, false, false);
      }
      if (op2 === 0x2a || op2 === 0x2c || op2 === 0x2d) {
        return shape(true, true, false, true, false, false, false, false);
      }
      return shape(true, true, false, false, false, false, false, false);
    }
    if (hasF3) {
      if (op2 === 0x38) {
        const op3 = opcodeAt + 2 < bytes.length ? (bytes[opcodeAt + 2] as number) : -1;
        if (op3 === 0xf6) return shape(true, true, false, true, false, false, false, false);
      }
      if (op2 === 0x2a || op2 === 0x2c || op2 === 0x2d || op2 === 0xb8 || op2 === 0xbc || op2 === 0xbd) {
        return shape(true, true, false, true, false, false, false, false);
      }
      return shape(true, true, false, false, false, false, false, false);
    }
    if (has66) {
      if (op2 === 0x6e || op2 === 0x7e) {
        return shape(true, true, false, true, false, false, false, true);
      }
      if (op2 === 0x71 || op2 === 0x72 || op2 === 0x73) {
        return shape(true, false, false, false, false, false, false, true);
      }
      if (
        (op2 >= 0x10 && op2 <= 0x17) ||
        op2 === 0x28 || op2 === 0x29 || op2 === 0x2e || op2 === 0x2f ||
        op2 === 0x50 || op2 === 0x51 ||
        (op2 >= 0x54 && op2 <= 0x5f) ||
        (op2 >= 0x60 && op2 <= 0x6d) ||
        op2 === 0x6f || op2 === 0x70 ||
        (op2 >= 0x74 && op2 <= 0x76) ||
        op2 === 0x7f ||
        op2 === 0xc2 || op2 === 0xc4 || op2 === 0xc5 || op2 === 0xc6 ||
        (op2 >= 0xd1 && op2 <= 0xdf) ||
        (op2 >= 0xe0 && op2 <= 0xe6) ||
        (op2 >= 0xe8 && op2 <= 0xef) ||
        (op2 >= 0xf1 && op2 <= 0xf6) ||
        (op2 >= 0xf8 && op2 <= 0xfe)
      ) {
        return shape(true, true, false, false, false, false, false, true);
      }
    }
    if (
      (op2 >= 0x10 && op2 <= 0x17) ||
      op2 === 0x28 || op2 === 0x29 || op2 === 0x2e || op2 === 0x2f ||
      (op2 >= 0x50 && op2 <= 0x5f) ||
      op2 === 0xc2 || op2 === 0xc6
    ) {
      return shape(true, true, false, false, false, false, false, false);
    }
    if (op2 >= 0x40 && op2 <= 0x4f) return shape(true, true, false, true, false, false, false);
    if (op2 === 0xaf) return shape(true, true, false, true, false, false, false);
    if (op2 === 0xb8 || op2 === 0xbc || op2 === 0xbd) return shape(true, true, false, true, false, false, false);
    if (op2 === 0xa4 || op2 === 0xa5 || op2 === 0xac || op2 === 0xad) return shape(true, true, false, true, false, false, false);
    if (op2 === 0xa3 || op2 === 0xab || op2 === 0xb3 || op2 === 0xbb) return shape(true, true, false, true, false, false, false);
    if (op2 === 0xba) return shape(true, false, false, true, false, false, false);
    if (op2 === 0xb0 || op2 === 0xb1) return shape(true, true, false, true, op2 === 0xb0, op2 === 0xb0, false);
    if (op2 === 0xc0 || op2 === 0xc1) return shape(true, true, false, true, op2 === 0xc0, op2 === 0xc0, false);
    if (op2 === 0xc7) return shape(true, false, false, true, false, false, false);
    if (op2 >= 0xc8 && op2 <= 0xcf) return shape(false, false, true, true, false, false, false);
    if (op2 === 0xa2 || op2 === 0xae) return SHAPE_NONE;
    if (op2 === 0x01) return shape(true, false, false, false, false, false, false);
    if (op2 === 0x38) {
      const op3 = opcodeAt + 2 < bytes.length ? (bytes[opcodeAt + 2] as number) : -1;
      if (op3 === 0xf0) return shape(true, true, false, true, false, true, false, false);
      if (op3 === 0xf1) return shape(true, true, false, true, false, false, false, false);
      if (op3 === 0xf6) return shape(true, true, false, true, false, false, false, true);
      if (op3 >= 0xc8 && op3 <= 0xcd) return shape(true, true, false, false, false, false, false, false);
      return shape(true, true, false, false, false, false, false, true);
    }
    if (op2 === 0x3a) {
      const op3 = opcodeAt + 2 < bytes.length ? (bytes[opcodeAt + 2] as number) : -1;
      if (op3 === 0x16 || op3 === 0x22) return shape(true, true, false, true, false, false, false, true);
      if (op3 === 0xcc) return shape(true, true, false, false, false, false, false, false);
      return shape(true, true, false, false, false, false, false, true);
    }
    if (op2 === 0xf0) return shape(true, true, false, false, false, false, false, false);
    if (op2 === 0xb6 || op2 === 0xbe) return shape(true, true, false, true, false, true, false);
    if (op2 === 0xb7 || op2 === 0xbf) return shape(true, true, false, true, false, false, false);
    if (op2 === 0x1f) return shape(true, false, false, true, false, false, false);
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
  // The flag instructions and the VEX and EVEX leading bytes rename and widen nothing.
  if (op === 0xf5 || op === 0xf8 || op === 0xf9 || op === 0xfc || op === 0xfd) return SHAPE_NONE;
  if (op === 0x9c || op === 0x9d || op === 0x68 || op === 0x6a) return SHAPE_NONE;
  if (op === 0xc4 || op === 0xc5 || op === 0x62) return SHAPE_NONE;
  // The string forms widen with REX.W and select no register with REX.B or REX.R.
  if (op === 0xa5 || op === 0xa7 || op === 0xab || op === 0xad || op === 0xaf) {
    return shape(false, false, false, true, false, false, false);
  }
  if (op === 0xa4 || op === 0xa6 || op === 0xaa || op === 0xac || op === 0xae) return SHAPE_NONE;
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
  if (op === 0x8f) return shape(true, false, false, false, false, false, false);
  if (op >= 0x91 && op <= 0x97) return shape(false, false, true, true, false, false, false);
  // 90+rd is `nop` until REX.B selects a register above rax. Only that exchange has a
  // register for REX.B to select and a width for 66 or REX.W to change, so without the
  // bit the shape offers neither and a 66 prefix stays redundant (`48 90` is handled below).
  if (op === 0x90) {
    return rexBBefore(bytes, opcodeAt, insnStart)
      ? shape(false, false, true, true, false, false, false)
      : SHAPE_NONE;
  }
  if (op === 0x98 || op === 0x99) return shape(false, false, false, true, false, false, false);
  if (op === 0xa8) return SHAPE_NONE;
  if (op === 0xa9) return shape(false, false, false, true, false, false, false);
  if (op >= 0xb0 && op <= 0xb7) return shape(false, false, true, false, false, false, true);
  if (op >= 0xb8 && op <= 0xbf) return shape(false, false, true, true, false, false, false);
  if (op === 0xc0) return shape(true, false, false, false, false, true, false);
  if (op === 0xc1) return shape(true, false, false, true, false, false, false);
  if (op === 0xc3 || op === 0xc9) return SHAPE_NONE;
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
 * Where the ModRM byte of the instruction whose opcode starts at `pos` begins. The 0F 38
 * and 0F 3A maps carry a third opcode byte, so their ModRM byte is one position later.
 */
function modrmPosition(bytes: readonly number[], pos: number): number {
  const opcode = bytes[pos] as number;
  if (opcode !== 0x0f) {
    return pos + 1;
  }
  const second = pos + 1 < bytes.length ? (bytes[pos + 1] as number) : -1;
  if (second === 0x38 || second === 0x3a) {
    return pos + 3;
  }
  return pos + 2;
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
    if (byte === 0x66 || byte === 0x67 || byte === 0x2e || byte === 0x3e || byte === 0x64 || byte === 0x65 || byte === 0xf3 || byte === 0xf2 || byte === 0xf0 || (byte >= 0x40 && byte <= 0x4f)) {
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
    if (byte === 0x66 || byte === 0x67 || byte === 0x2e || byte === 0x3e || byte === 0x64 || byte === 0x65 || byte === 0xf3 || byte === 0xf2 || byte === 0xf0) {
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
  // `48 90` (`rex.W nop`, with no 66/other prefixes) is a canonical two-byte nop.
  if (rex === 0x48 && pos === offset + 1 && pos < bytes.length && bytes[pos] === 0x90) {
    return "";
  }
  const w = (rex & 8) !== 0;
  const r = (rex & 4) !== 0;
  const x = (rex & 2) !== 0;
  const b = (rex & 1) !== 0;
  const shapeHere = shapeOf(bytes, pos, offset);
  // A two-byte opcode puts its ModRM byte one position later, and the 0F 38 and 0F 3A
  // maps add an opcode byte of their own before the ModRM byte.
  const modrmAt = modrmPosition(bytes, pos);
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

export type DecodeOneX64Result = { ok: true; insn: DecodedInsn } | DecodeFailure;

/**
 * Decodes a single x86-64 instruction starting at `offset` inside `bytes`, applying the same
 * length, `0x66` prefix, and REX prefix validation as `decodeLeaf`.
 */
export function decodeOneX64(bytes: readonly number[], offset: number = 0): DecodeOneX64Result {
  if (!Number.isInteger(offset) || offset < 0 || offset >= bytes.length) {
    return { ok: false, code: "undecodable", offset, bytesHex: "", message: "offset out of range" };
  }
  const result = decodeOne(bytes, offset);
  if ("ok" in result && result.ok === false) {
    return result;
  }
  const insn = result as DecodedInsn;
  if (insn.length <= 0) {
    return failure("undecodable", offset, bytes, "zero-length instruction");
  }
  if ((bytes[offset] as number) === 0x66) {
    // Exact 2-byte `66 90` (data16 nop, no other prefix) is a canonical x86-64 alignment nop.
    const is66Nop = insn.length === 2 && insn.opClass === "nop" && (bytes[offset + 1] as number) === 0x90;
    if (!is66Nop) {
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
  }
  const rexProblem = rexPrefixProblem(bytes, offset);
  if (rexProblem !== "") {
    return failure("opcode-not-allowed", offset, bytes, rexProblem);
  }
  for (let pi = offset; pi < offset + insn.length; pi++) {
    const pb = bytes[pi] as number;
    if (pb === 0x64 || pb === 0x65) {
      if (insn.memAccess.length === 0) {
        return failure(
          "opcode-not-allowed",
          offset,
          bytes,
          "segment prefix requires a memory operand",
        );
      }
      insn.segPrefix = pb === 0x64 ? "fs" : "gs";
      break;
    }
    if (pb === 0x66 || pb === 0x67 || pb === 0x2e || pb === 0x3e || pb === 0xf3 || pb === 0xf2 || pb === 0xf0 || (pb >= 0x40 && pb <= 0x4f)) {
      continue;
    }
    break;
  }
  return { ok: true, insn };
}

export function decodeLeaf(bytes: readonly number[], maxInsns?: number): DecodeResult {
  const insns: DecodedInsn[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (maxInsns !== undefined && insns.length >= maxInsns) {
      return {
        ok: false,
        code: "instruction-budget-exceeded",
        offset,
        bytesHex: "",
        message: `instruction count exceeds ${String(maxInsns)}-instruction budget`,
      };
    }
    const one = decodeOneX64(bytes, offset);
    if (one.ok === false) {
      return one;
    }
    const insn = one.insn;
    insns.push(insn);
    offset += one.insn.length;
  }
  return { ok: true, insns };
}

export type X64DecodedForm = {
  opClass: string;
  opName: string;
  countForm: "any" | "imm" | "reg" | "mem";
};

const X64_BASE_FORMS: readonly X64DecodedForm[] = [
  // Scalar data movement, stack, nop, CET
  { opClass: "mov", opName: "mov", countForm: "any" },
  { opClass: "movzx", opName: "movzx", countForm: "any" },
  { opClass: "movsx", opName: "movsx", countForm: "any" },
  { opClass: "lea", opName: "lea", countForm: "any" },
  { opClass: "push", opName: "push", countForm: "any" },
  { opClass: "pop", opName: "pop", countForm: "any" },
  { opClass: "nop", opName: "nop", countForm: "any" },
  { opClass: "cet_endbr", opName: "endbr64", countForm: "any" },

  // Scalar integer ALU, compare, flags, branchless select
  { opClass: "alu", opName: "add", countForm: "any" },
  { opClass: "alu", opName: "sub", countForm: "any" },
  { opClass: "alu", opName: "and", countForm: "any" },
  { opClass: "alu", opName: "or", countForm: "any" },
  { opClass: "alu", opName: "xor", countForm: "any" },
  { opClass: "adc", opName: "adc", countForm: "any" },
  { opClass: "sbb", opName: "sbb", countForm: "any" },
  { opClass: "adx", opName: "adcx", countForm: "any" },
  { opClass: "adx", opName: "adox", countForm: "any" },
  { opClass: "incdec", opName: "inc", countForm: "any" },
  { opClass: "incdec", opName: "dec", countForm: "any" },
  { opClass: "unary", opName: "neg", countForm: "any" },
  { opClass: "unary", opName: "not", countForm: "any" },
  { opClass: "cmp", opName: "cmp", countForm: "any" },
  { opClass: "test", opName: "test", countForm: "any" },
  { opClass: "cdq", opName: "cdq", countForm: "any" },
  { opClass: "cdq", opName: "cqo", countForm: "any" },
  { opClass: "cbw", opName: "cbw", countForm: "any" },
  { opClass: "cbw", opName: "cwde", countForm: "any" },
  { opClass: "cbw", opName: "cdqe", countForm: "any" },
  { opClass: "leave", opName: "leave", countForm: "any" },
  { opClass: "cdq", opName: "cwd", countForm: "any" },
  { opClass: "flags", opName: "cmc", countForm: "any" },
  { opClass: "flags", opName: "clc", countForm: "any" },
  { opClass: "flags", opName: "stc", countForm: "any" },
  { opClass: "flags", opName: "cld", countForm: "any" },
  { opClass: "flags", opName: "std", countForm: "any" },
  { opClass: "flags", opName: "pushfq", countForm: "any" },
  { opClass: "flags", opName: "popfq", countForm: "any" },
  { opClass: "setcc", opName: "setcc", countForm: "any" },
  { opClass: "cmovcc", opName: "cmovcc", countForm: "any" },

  // Integer multiply, divide, shifts, rotates
  { opClass: "imul", opName: "imul", countForm: "any" },
  { opClass: "mul", opName: "mul", countForm: "any" },
  { opClass: "div", opName: "div", countForm: "any" },
  { opClass: "idiv", opName: "idiv", countForm: "any" },
  { opClass: "shift", opName: "shl", countForm: "imm" },
  { opClass: "shift", opName: "shr", countForm: "imm" },
  { opClass: "shift", opName: "sar", countForm: "imm" },
  { opClass: "shift", opName: "shl", countForm: "reg" },
  { opClass: "shift", opName: "shr", countForm: "reg" },
  { opClass: "shift", opName: "sar", countForm: "reg" },
  { opClass: "rotate", opName: "rol", countForm: "imm" },
  { opClass: "rotate", opName: "ror", countForm: "imm" },
  { opClass: "rotate", opName: "rol", countForm: "reg" },
  { opClass: "rotate", opName: "ror", countForm: "reg" },
  { opClass: "rotate", opName: "rcl", countForm: "imm" },
  { opClass: "rotate", opName: "rcr", countForm: "imm" },
  { opClass: "rotate", opName: "rcl", countForm: "reg" },
  { opClass: "rotate", opName: "rcr", countForm: "reg" },
  { opClass: "shift_double", opName: "shld", countForm: "imm" },
  { opClass: "shift_double", opName: "shld", countForm: "reg" },
  { opClass: "shift_double", opName: "shrd", countForm: "imm" },
  { opClass: "shift_double", opName: "shrd", countForm: "reg" },

  // Exchange, bitops, atomics, string, system
  { opClass: "xchg", opName: "xchg", countForm: "reg" },
  { opClass: "xchg", opName: "xchg", countForm: "mem" },
  { opClass: "popcnt", opName: "popcnt", countForm: "any" },
  { opClass: "bitscan", opName: "bsf", countForm: "any" },
  { opClass: "bitscan", opName: "bsr", countForm: "any" },
  { opClass: "bitscan", opName: "tzcnt", countForm: "any" },
  { opClass: "bitscan", opName: "lzcnt", countForm: "any" },
  { opClass: "bittest", opName: "bt", countForm: "any" },
  { opClass: "bittest", opName: "bts", countForm: "any" },
  { opClass: "bittest", opName: "btr", countForm: "any" },
  { opClass: "bittest", opName: "btc", countForm: "any" },
  { opClass: "bswap", opName: "bswap", countForm: "any" },
  { opClass: "xadd", opName: "xadd", countForm: "any" },
  { opClass: "cmpxchg", opName: "cmpxchg", countForm: "any" },
  { opClass: "cmpxchg", opName: "cmpxchg16b", countForm: "any" },
  { opClass: "pause", opName: "pause", countForm: "any" },
  { opClass: "barrier", opName: "lfence", countForm: "any" },
  { opClass: "barrier", opName: "sfence", countForm: "any" },
  { opClass: "barrier", opName: "mfence", countForm: "any" },
  { opClass: "cpuid", opName: "cpuid", countForm: "any" },
  { opClass: "xgetbv", opName: "xgetbv", countForm: "any" },
  { opClass: "syscall", opName: "syscall", countForm: "any" },
  { opClass: "string", opName: "movsb", countForm: "any" },
  { opClass: "string", opName: "movsw", countForm: "any" },
  { opClass: "string", opName: "movsd", countForm: "any" },
  { opClass: "string", opName: "movsq", countForm: "any" },
  { opClass: "string", opName: "stosb", countForm: "any" },
  { opClass: "string", opName: "stosw", countForm: "any" },
  { opClass: "string", opName: "stosd", countForm: "any" },
  { opClass: "string", opName: "stosq", countForm: "any" },
  { opClass: "string", opName: "cmpsb", countForm: "any" },
  { opClass: "string", opName: "cmpsw", countForm: "any" },
  { opClass: "string", opName: "cmpsd", countForm: "any" },
  { opClass: "string", opName: "cmpsq", countForm: "any" },
  { opClass: "string", opName: "lodsb", countForm: "any" },
  { opClass: "string", opName: "lodsw", countForm: "any" },
  { opClass: "string", opName: "lodsd", countForm: "any" },
  { opClass: "string", opName: "lodsq", countForm: "any" },
  { opClass: "string", opName: "scasb", countForm: "any" },
  { opClass: "string", opName: "scasw", countForm: "any" },
  { opClass: "string", opName: "scasd", countForm: "any" },
  { opClass: "string", opName: "scasq", countForm: "any" },

  // Control flow
  { opClass: "jmp", opName: "jmp", countForm: "any" },
  { opClass: "jmp_indirect", opName: "jmp", countForm: "any" },
  { opClass: "jcc", opName: "jcc", countForm: "any" },
  { opClass: "call", opName: "call", countForm: "any" },
  { opClass: "ret", opName: "ret", countForm: "any" },

  // SSE / SSE2 forms
  { opClass: "sse_mov", opName: "movd", countForm: "any" },
  { opClass: "sse_mov", opName: "movq", countForm: "any" },
  { opClass: "sse_mov", opName: "movdqa", countForm: "any" },
  { opClass: "sse_mov", opName: "movdqu", countForm: "any" },
  { opClass: "sse_mov", opName: "movaps", countForm: "any" },
  { opClass: "sse_mov", opName: "movups", countForm: "any" },
  { opClass: "sse_mov", opName: "movapd", countForm: "any" },
  { opClass: "sse_mov", opName: "movupd", countForm: "any" },
  { opClass: "sse_mov", opName: "movss", countForm: "any" },
  { opClass: "sse_mov", opName: "movsd", countForm: "any" },
  { opClass: "sse_mov", opName: "movlps", countForm: "any" },
  { opClass: "sse_mov", opName: "movhps", countForm: "any" },
  { opClass: "sse_mov", opName: "movlpd", countForm: "any" },
  { opClass: "sse_mov", opName: "movhpd", countForm: "any" },
  { opClass: "sse_mov", opName: "movhlps", countForm: "any" },
  { opClass: "sse_mov", opName: "movlhps", countForm: "any" },
  { opClass: "sse_mov", opName: "movmskps", countForm: "any" },
  { opClass: "sse_bitwise", opName: "pand", countForm: "any" },
  { opClass: "sse_bitwise", opName: "pandn", countForm: "any" },
  { opClass: "sse_bitwise", opName: "por", countForm: "any" },
  { opClass: "sse_bitwise", opName: "pxor", countForm: "any" },
  { opClass: "sse_bitwise", opName: "andps", countForm: "any" },
  { opClass: "sse_bitwise", opName: "andnps", countForm: "any" },
  { opClass: "sse_bitwise", opName: "orps", countForm: "any" },
  { opClass: "sse_bitwise", opName: "xorps", countForm: "any" },
  { opClass: "sse_bitwise", opName: "andpd", countForm: "any" },
  { opClass: "sse_bitwise", opName: "andnpd", countForm: "any" },
  { opClass: "sse_bitwise", opName: "orpd", countForm: "any" },
  { opClass: "sse_bitwise", opName: "xorpd", countForm: "any" },
  { opClass: "sse_arith", opName: "paddb", countForm: "any" },
  { opClass: "sse_arith", opName: "paddw", countForm: "any" },
  { opClass: "sse_arith", opName: "paddd", countForm: "any" },
  { opClass: "sse_arith", opName: "paddq", countForm: "any" },
  { opClass: "sse_arith", opName: "psubb", countForm: "any" },
  { opClass: "sse_arith", opName: "psubw", countForm: "any" },
  { opClass: "sse_arith", opName: "psubd", countForm: "any" },
  { opClass: "sse_arith", opName: "psubq", countForm: "any" },
  { opClass: "sse_arith", opName: "paddusb", countForm: "any" },
  { opClass: "sse_arith", opName: "paddusw", countForm: "any" },
  { opClass: "sse_arith", opName: "psubusb", countForm: "any" },
  { opClass: "sse_arith", opName: "psubusw", countForm: "any" },
  { opClass: "sse_arith", opName: "paddsb", countForm: "any" },
  { opClass: "sse_arith", opName: "paddsw", countForm: "any" },
  { opClass: "sse_arith", opName: "psubsb", countForm: "any" },
  { opClass: "sse_arith", opName: "psubsw", countForm: "any" },
  { opClass: "sse_arith", opName: "pminub", countForm: "any" },
  { opClass: "sse_arith", opName: "pmaxub", countForm: "any" },
  { opClass: "sse_arith", opName: "pminsw", countForm: "any" },
  { opClass: "sse_arith", opName: "pmaxsw", countForm: "any" },
  { opClass: "sse_arith", opName: "pmullw", countForm: "any" },
  { opClass: "sse_arith", opName: "pmuludq", countForm: "any" },
  { opClass: "sse_arith", opName: "psadbw", countForm: "any" },
  { opClass: "sse_arith", opName: "pavgb", countForm: "any" },
  { opClass: "sse_arith", opName: "pavgw", countForm: "any" },
  { opClass: "sse_arith", opName: "pmulhuw", countForm: "any" },
  { opClass: "sse_arith", opName: "pmulhw", countForm: "any" },
  { opClass: "sse_arith", opName: "pmaddwd", countForm: "any" },
  { opClass: "sse_arith", opName: "addss", countForm: "any" },
  { opClass: "sse_arith", opName: "subss", countForm: "any" },
  { opClass: "sse_arith", opName: "mulss", countForm: "any" },
  { opClass: "sse_arith", opName: "divss", countForm: "any" },
  { opClass: "sse_arith", opName: "sqrtss", countForm: "any" },
  { opClass: "sse_arith", opName: "rcpss", countForm: "any" },
  { opClass: "sse_arith", opName: "rsqrtss", countForm: "any" },
  { opClass: "sse_arith", opName: "minss", countForm: "any" },
  { opClass: "sse_arith", opName: "maxss", countForm: "any" },
  { opClass: "sse_arith", opName: "addps", countForm: "any" },
  { opClass: "sse_arith", opName: "subps", countForm: "any" },
  { opClass: "sse_arith", opName: "mulps", countForm: "any" },
  { opClass: "sse_arith", opName: "divps", countForm: "any" },
  { opClass: "sse_arith", opName: "sqrtps", countForm: "any" },
  { opClass: "sse_arith", opName: "rcpps", countForm: "any" },
  { opClass: "sse_arith", opName: "rsqrtps", countForm: "any" },
  { opClass: "sse_arith", opName: "minps", countForm: "any" },
  { opClass: "sse_arith", opName: "maxps", countForm: "any" },
  { opClass: "sse_arith", opName: "addsd", countForm: "any" },
  { opClass: "sse_arith", opName: "subsd", countForm: "any" },
  { opClass: "sse_arith", opName: "mulsd", countForm: "any" },
  { opClass: "sse_arith", opName: "divsd", countForm: "any" },
  { opClass: "sse_arith", opName: "sqrtsd", countForm: "any" },
  { opClass: "sse_arith", opName: "minsd", countForm: "any" },
  { opClass: "sse_arith", opName: "maxsd", countForm: "any" },
  { opClass: "sse_fp", opName: "unpcklpd", countForm: "any" },
  { opClass: "sse_fp", opName: "unpckhpd", countForm: "any" },
  { opClass: "sse_fp", opName: "movmskpd", countForm: "any" },
  { opClass: "sse_fp", opName: "sqrtpd", countForm: "any" },
  { opClass: "sse_fp", opName: "addpd", countForm: "any" },
  { opClass: "sse_fp", opName: "mulpd", countForm: "any" },
  { opClass: "sse_fp", opName: "cvtpd2ps", countForm: "any" },
  { opClass: "sse_fp", opName: "subpd", countForm: "any" },
  { opClass: "sse_fp", opName: "minpd", countForm: "any" },
  { opClass: "sse_fp", opName: "divpd", countForm: "any" },
  { opClass: "sse_fp", opName: "maxpd", countForm: "any" },
  { opClass: "sse_fp", opName: "cmppd", countForm: "any" },
  { opClass: "sse_fp", opName: "shufpd", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtsi2ss", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtss2si", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvttss2si", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtsi2sd", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtsd2si", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvttsd2si", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtsd2ss", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtss2sd", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtps2dq", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvttps2dq", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtdq2ps", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtps2pd", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtdq2pd", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvtpd2dq", countForm: "any" },
  { opClass: "sse_cvt", opName: "cvttpd2dq", countForm: "any" },
  { opClass: "sse_cmp", opName: "pcmpeqb", countForm: "any" },
  { opClass: "sse_cmp", opName: "pcmpeqw", countForm: "any" },
  { opClass: "sse_cmp", opName: "pcmpeqd", countForm: "any" },
  { opClass: "sse_cmp", opName: "pcmpgtb", countForm: "any" },
  { opClass: "sse_cmp", opName: "pcmpgtw", countForm: "any" },
  { opClass: "sse_cmp", opName: "pcmpgtd", countForm: "any" },
  { opClass: "sse_cmp", opName: "ucomiss", countForm: "any" },
  { opClass: "sse_cmp", opName: "comiss", countForm: "any" },
  { opClass: "sse_cmp", opName: "cmpss", countForm: "any" },
  { opClass: "sse_cmp", opName: "cmpps", countForm: "any" },
  { opClass: "sse_cmp", opName: "ucomisd", countForm: "any" },
  { opClass: "sse_cmp", opName: "comisd", countForm: "any" },
  { opClass: "sse_cmp", opName: "cmpsd", countForm: "any" },
  { opClass: "sse_shift", opName: "psllw", countForm: "imm" },
  { opClass: "sse_shift", opName: "psllw", countForm: "reg" },
  { opClass: "sse_shift", opName: "psllw", countForm: "mem" },
  { opClass: "sse_shift", opName: "pslld", countForm: "imm" },
  { opClass: "sse_shift", opName: "pslld", countForm: "reg" },
  { opClass: "sse_shift", opName: "pslld", countForm: "mem" },
  { opClass: "sse_shift", opName: "psllq", countForm: "imm" },
  { opClass: "sse_shift", opName: "psllq", countForm: "reg" },
  { opClass: "sse_shift", opName: "psllq", countForm: "mem" },
  { opClass: "sse_shift", opName: "psrlw", countForm: "imm" },
  { opClass: "sse_shift", opName: "psrlw", countForm: "reg" },
  { opClass: "sse_shift", opName: "psrlw", countForm: "mem" },
  { opClass: "sse_shift", opName: "psrld", countForm: "imm" },
  { opClass: "sse_shift", opName: "psrld", countForm: "reg" },
  { opClass: "sse_shift", opName: "psrld", countForm: "mem" },
  { opClass: "sse_shift", opName: "psrlq", countForm: "imm" },
  { opClass: "sse_shift", opName: "psrlq", countForm: "reg" },
  { opClass: "sse_shift", opName: "psrlq", countForm: "mem" },
  { opClass: "sse_shift", opName: "psraw", countForm: "imm" },
  { opClass: "sse_shift", opName: "psraw", countForm: "reg" },
  { opClass: "sse_shift", opName: "psraw", countForm: "mem" },
  { opClass: "sse_shift", opName: "psrad", countForm: "imm" },
  { opClass: "sse_shift", opName: "psrad", countForm: "reg" },
  { opClass: "sse_shift", opName: "psrad", countForm: "mem" },
  { opClass: "sse_shift", opName: "pslldq", countForm: "imm" },
  { opClass: "sse_shift", opName: "psrldq", countForm: "imm" },
  { opClass: "sse_shuffle", opName: "pshufd", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pshuflw", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pshufhw", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pshufb", countForm: "any" },
  { opClass: "sse_shuffle", opName: "shufps", countForm: "any" },
  { opClass: "sse_shuffle", opName: "punpcklbw", countForm: "any" },
  { opClass: "sse_shuffle", opName: "punpckhbw", countForm: "any" },
  { opClass: "sse_shuffle", opName: "punpcklwd", countForm: "any" },
  { opClass: "sse_shuffle", opName: "punpckhwd", countForm: "any" },
  { opClass: "sse_shuffle", opName: "punpckldq", countForm: "any" },
  { opClass: "sse_shuffle", opName: "punpckhdq", countForm: "any" },
  { opClass: "sse_shuffle", opName: "punpcklqdq", countForm: "any" },
  { opClass: "sse_shuffle", opName: "punpckhqdq", countForm: "any" },
  { opClass: "sse_shuffle", opName: "unpcklps", countForm: "any" },
  { opClass: "sse_shuffle", opName: "unpckhps", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pinsrw", countForm: "any" },
  { opClass: "sse_pack", opName: "packsswb", countForm: "any" },
  { opClass: "sse_pack", opName: "packuswb", countForm: "any" },
  { opClass: "sse_pack", opName: "packssdw", countForm: "any" },
  { opClass: "sse_pack", opName: "packusdw", countForm: "any" },
  { opClass: "sse_bitmask", opName: "pmovmskb", countForm: "any" },
  // SSE3 / SSSE3 / SSE4.1 / SSE4.2 forms
  { opClass: "sse_mov", opName: "lddqu", countForm: "any" },
  { opClass: "sse_shuffle", opName: "movddup", countForm: "any" },
  { opClass: "sse_shuffle", opName: "movsldup", countForm: "any" },
  { opClass: "sse_shuffle", opName: "movshdup", countForm: "any" },
  { opClass: "sse_shuffle", opName: "palignr", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pblendw", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pblendvb", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pextrb", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pextrw", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pextrd", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pextrq", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pinsrb", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pinsrd", countForm: "any" },
  { opClass: "sse_shuffle", opName: "pinsrq", countForm: "any" },
  { opClass: "sse_arith", opName: "phaddw", countForm: "any" },
  { opClass: "sse_arith", opName: "phaddd", countForm: "any" },
  { opClass: "sse_arith", opName: "pmaddubsw", countForm: "any" },
  { opClass: "sse_arith", opName: "pmulhrsw", countForm: "any" },
  { opClass: "sse_arith", opName: "phsubw", countForm: "any" },
  { opClass: "sse_arith", opName: "phsubd", countForm: "any" },
  { opClass: "sse_arith", opName: "psignb", countForm: "any" },
  { opClass: "sse_arith", opName: "psignw", countForm: "any" },
  { opClass: "sse_arith", opName: "psignd", countForm: "any" },
  { opClass: "sse_arith", opName: "pabsb", countForm: "any" },
  { opClass: "sse_arith", opName: "pabsw", countForm: "any" },
  { opClass: "sse_arith", opName: "pabsd", countForm: "any" },
  { opClass: "sse_arith", opName: "pminsb", countForm: "any" },
  { opClass: "sse_arith", opName: "pminsd", countForm: "any" },
  { opClass: "sse_arith", opName: "pminuw", countForm: "any" },
  { opClass: "sse_arith", opName: "pminud", countForm: "any" },
  { opClass: "sse_arith", opName: "pmaxsb", countForm: "any" },
  { opClass: "sse_arith", opName: "pmaxsd", countForm: "any" },
  { opClass: "sse_arith", opName: "pmaxuw", countForm: "any" },
  { opClass: "sse_arith", opName: "pmaxud", countForm: "any" },
  { opClass: "sse_arith", opName: "pmulld", countForm: "any" },
  { opClass: "sse_arith", opName: "phminposuw", countForm: "any" },
  { opClass: "sse_cmp", opName: "ptest", countForm: "any" },
  { opClass: "sse_cmp", opName: "pcmpeqq", countForm: "any" },
  { opClass: "sse_cmp", opName: "pcmpgtq", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovsxbw", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovsxbd", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovsxbq", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovsxwd", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovsxwq", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovsxdq", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovzxbw", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovzxbd", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovzxbq", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovzxwd", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovzxwq", countForm: "any" },
  { opClass: "sse_cvt", opName: "pmovzxdq", countForm: "any" },
  { opClass: "sse_cvt", opName: "roundps", countForm: "any" },
  { opClass: "sse_cvt", opName: "roundpd", countForm: "any" },
  { opClass: "sse_cvt", opName: "roundss", countForm: "any" },
  { opClass: "sse_cvt", opName: "roundsd", countForm: "any" },
  { opClass: "crc32", opName: "crc32", countForm: "any" },
  // Hardware crypto (AES-NI, PCLMULQDQ, SHA-NI)
  { opClass: "crypto", opName: "aesenc", countForm: "any" },
  { opClass: "crypto", opName: "aesenclast", countForm: "any" },
  { opClass: "crypto", opName: "aesdec", countForm: "any" },
  { opClass: "crypto", opName: "aesdeclast", countForm: "any" },
  { opClass: "crypto", opName: "aesimc", countForm: "any" },
  { opClass: "crypto", opName: "aeskeygenassist", countForm: "any" },
  { opClass: "crypto", opName: "pclmulqdq", countForm: "any" },
  { opClass: "crypto", opName: "sha1rnds4", countForm: "any" },
  { opClass: "crypto", opName: "sha1nexte", countForm: "any" },
  { opClass: "crypto", opName: "sha1msg1", countForm: "any" },
  { opClass: "crypto", opName: "sha1msg2", countForm: "any" },
  { opClass: "crypto", opName: "sha256rnds2", countForm: "any" },
  { opClass: "crypto", opName: "sha256msg1", countForm: "any" },
  { opClass: "crypto", opName: "sha256msg2", countForm: "any" },
];

/**
 * Returns the closed, deduplicated list of `(opClass, opName, countForm)` tuples this
 * x86-64 decoder can emit, combining scalar/SSE forms with every entry of `VECTOR_FORMS`.
 */
export function x64DecodedForms(): readonly X64DecodedForm[] {
  const out: X64DecodedForm[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < X64_BASE_FORMS.length; i++) {
    const f = X64_BASE_FORMS[i] as X64DecodedForm;
    const key = f.opClass + ":" + f.opName + ":" + f.countForm;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(f);
    }
  }
  for (let i = 0; i < VECTOR_FORMS.length; i++) {
    const vf = VECTOR_FORMS[i] as VecForm;
    const addForm = (opClass: string, opName: string, countForm: "any" | "imm" | "reg" | "mem"): void => {
      const key = opClass + ":" + opName + ":" + countForm;
      if (!seen.has(key)) {
        seen.add(key);
        out.push({ opClass, opName, countForm });
      }
    };
    if (vf.layout === "shiftimm_evex") {
      if (vf.opcode === 0x71) {
        addForm(vf.opClass, "vpsrlw", "any");
        addForm(vf.opClass, "vpsraw", "any");
        addForm(vf.opClass, "vpsllw", "any");
      } else if (vf.opcode === 0x72) {
        addForm(vf.opClass, "vprord", "any");
        addForm(vf.opClass, "vprold", "any");
        addForm(vf.opClass, "vpsrld", "any");
        addForm(vf.opClass, "vpsrad", "any");
        addForm(vf.opClass, "vpslld", "any");
        addForm(vf.opClass, "vprorq", "any");
        addForm(vf.opClass, "vprolq", "any");
        addForm(vf.opClass, "vpsraq", "any");
      } else {
        addForm(vf.opClass, "vpsrlq", "any");
        addForm(vf.opClass, "vpsrldq", "any");
        addForm(vf.opClass, "vpsllq", "any");
        addForm(vf.opClass, "vpslldq", "any");
      }
      continue;
    }
    if (vf.layout === "shiftimm_vex") {
      if (vf.opcode === 0x71) {
        addForm(vf.opClass, "vpsrlw", "imm");
        addForm(vf.opClass, "vpsraw", "imm");
        addForm(vf.opClass, "vpsllw", "imm");
      } else if (vf.opcode === 0x72) {
        addForm(vf.opClass, "vpsrld", "imm");
        addForm(vf.opClass, "vpsrad", "imm");
        addForm(vf.opClass, "vpslld", "imm");
      } else {
        addForm(vf.opClass, "vpsrlq", "imm");
        addForm(vf.opClass, "vpsrldq", "imm");
        addForm(vf.opClass, "vpsllq", "imm");
        addForm(vf.opClass, "vpslldq", "imm");
      }
      continue;
    }
    if (vf.layout === "vec3_cnt128") {
      addForm(vf.opClass, vf.mnemonic, "reg");
      addForm(vf.opClass, vf.mnemonic, "mem");
      continue;
    }
    if (vf.opClass === "avx_shift" && vf.layout === "vec3") {
      addForm(vf.opClass, vf.mnemonic, "reg");
      addForm(vf.opClass, vf.mnemonic, "mem");
      continue;
    }
    if (vf.layout === "bmi_unary") {
      addForm(vf.opClass, "blsr", "any");
      addForm(vf.opClass, "blsmsk", "any");
      addForm(vf.opClass, "blsi", "any");
      continue;
    }
    addForm(vf.opClass, vf.mnemonic, "any");
    if (vf.layout === "shiftimm_d") {
      addForm(vf.opClass, "vpslld", "any");
    }
  }
  return out;
}

export { CALLER_SAVED, CALLEE_SAVED, widthOfReg };
