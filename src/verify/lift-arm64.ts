/**
 * Two-tier AArch64 (ARM64) lifter and decoder semantic-field cross-check (Step 5).
 *
 * `liftArm64Insn` translates a `DecodedInsn` from `decode-arm64.ts` into `LiftedArm64Insn`:
 *   - `tier: "exact"` for core scalar A64 integer, logical, carry, shift/rotate, bitfield,
 *     multiply/divide, conditional-select, memory (including pair & writeback), and control flow.
 *   - `tier: "havoc"` for unmodeled instructions (NEON/FP, `svc`, atomics, barriers, system
 *     registers, and PAC), emitting explicit `touch`, `havocReg`, `havocMem`, `havocFlags`,
 *     and `sideEffect` statements.
 *
 * `deriveArm64DecodedSemantics` derives `DecodedInsn`'s semantic fields purely from the lifted
 * IR statements, and `assertArm64LifterMatchesDecoder` asserts exact agreement with `decodeArm64Leaf`.
 */
import type {
  Arm64ExtendKind,
  Arm64OperandModifier,
  BranchKind,
  DecodedInsn,
  FlagEffect,
  MemAccess,
} from "../arch/insn.ts";
import { decodeBitmasks } from "../arm64/emu/arith.ts";
import { ARM64_CONDITIONS, arm64GprIndex, arm64GprName, arm64NormalizeReg } from "./isa-arm64.ts";
import {
  u64FromLoHi,
  u64FromSignedInt,
  type DerivedDecodedSemantics,
  type U64Word,
} from "./ir-x64.ts";
import type {
  Arm64Addr,
  Arm64BinOp,
  Arm64Expr,
  Arm64FlagSpec,
  Arm64RegPlace,
  Arm64Stmt,
  Arm64UnOp,
  Arm64VecAcrossOp,
  Arm64VecArithOp,
  Arm64VecBitwiseOp,
  Arm64VecCmpOp,
  Arm64VecExpr,
  Arm64VecPermOp,
  Arm64VecShiftImmOp,
  Arm64Width,
  LiftedArm64Insn,
} from "./ir-arm64.ts";

const WMASK_BUF = new Uint32Array(2);
const TMASK_BUF = new Uint32Array(2);

function parseArm64WordHex(bytesHex: string): number {
  const parts = bytesHex.trim().split(" ");
  if (parts.length < 4) return 0;
  const b0 = parseInt(parts[0] as string, 16) & 0xff;
  const b1 = parseInt(parts[1] as string, 16) & 0xff;
  const b2 = parseInt(parts[2] as string, 16) & 0xff;
  const b3 = parseInt(parts[3] as string, 16) & 0xff;
  return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
}

function wBits(word: number, hi: number, lo: number): number {
  const width = hi - lo + 1;
  const mask = width === 32 ? 0xffffffff : ((1 << width) - 1) >>> 0;
  return ((word >>> lo) & mask) >>> 0;
}

function wBit(word: number, pos: number): number {
  return (word >>> pos) & 1;
}

function wSignExtend(value: number, width: number): number {
  const shift = 32 - width;
  return (value << shift) >> shift;
}

function makePlace(rawReg: string, width: Arm64Width): Arm64RegPlace {
  const norm = arm64NormalizeReg(rawReg);
  return { reg: norm, width };
}

function regExpr(rawReg: string, width: Arm64Width): Arm64Expr {
  const norm = arm64NormalizeReg(rawReg);
  if (norm === "xzr") {
    return { kind: "const", width, value: u64FromLoHi(0, 0) };
  }
  return { kind: "reg", place: { reg: norm, width } };
}

function applyModifier(expr: Arm64Expr, width: Arm64Width, mod: Arm64OperandModifier | null | undefined): Arm64Expr {
  if (mod === undefined || mod === null) return expr;
  if (mod.kind === "shift") {
    return { kind: "shiftMod", width, shift: mod.shift, amount: mod.amount, x: expr };
  }
  return { kind: "extMod", width, extend: mod.extend, amount: mod.amount, x: expr };
}

function memToArm64Addr(m: MemAccess, pcOffset: number, indexExtend: Arm64ExtendKind | null = null): Arm64Addr {
  const scale: 1 | 2 | 4 | 8 | 16 = m.scale === 2 || m.scale === 4 || m.scale === 8 || m.scale === 16 ? m.scale : 1;
  return {
    base: m.base !== null ? arm64NormalizeReg(m.base) : "sp",
    // Preserve exact index spelling (`wN` vs `xN`) so UXTW/SXTW memory accesses stay identical to `decodeArm64Leaf`.
    index: m.index,
    scale,
    // `decodeArm64Leaf` stores absolute code-relative target (`offset + simm19*4`) in `m.disp` for `ldr_lit`;
    // store the PC-relative delta here so `evalArm64Addr` (`pcOffset + disp`) does not add `pcOffset` twice.
    disp: m.ripRelative ? m.disp - pcOffset : m.disp,
    indexExtend,
    pcRelative: m.ripRelative,
    pcOffset,
  };
}

function addrToMemAccess(addr: Arm64Addr, width: number, kind: MemAccess["kind"]): MemAccess {
  return {
    kind,
    base: addr.pcRelative ? null : addr.base,
    index: addr.index,
    scale: addr.scale,
    disp: addr.pcRelative ? addr.pcOffset + addr.disp : addr.disp,
    width,
    ripRelative: addr.pcRelative,
  };
}

function liftHavoc(insn: DecodedInsn, reason: string): LiftedArm64Insn {
  const stmts: Arm64Stmt[] = [];
  const memReads: MemAccess[] = [];
  const memWrites: MemAccess[] = [];
  for (let i = 0; i < insn.memAccess.length; i++) {
    const m = insn.memAccess[i] as MemAccess;
    if (m.kind === "read") memReads.push(m);
    else memWrites.push(m);
  }
  const reads: string[] = [];
  for (let i = 0; i < insn.readsRegs.length; i++) {
    const r = arm64NormalizeReg(insn.readsRegs[i] as string);
    if (r !== "xzr" && reads.indexOf(r) < 0) reads.push(r);
  }
  if (reads.length > 0 || memReads.length > 0) {
    stmts.push({ kind: "touch", reads, memReads });
  }
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const wReg = arm64NormalizeReg(insn.writesRegs[i] as string);
    if (wReg === "xzr") continue;
    const stmt: Arm64Stmt =
      wReg === "sp" && insn.stackDelta !== 0
        ? { kind: "havocReg", place: { reg: wReg, width: insn.opWidth }, reason, stackDelta: insn.stackDelta }
        : insn.condition !== null
          ? { kind: "havocReg", place: { reg: wReg, width: insn.opWidth }, reason, condition: insn.condition }
          : { kind: "havocReg", place: { reg: wReg, width: insn.opWidth }, reason };
    stmts.push(stmt);
  }
  for (let i = 0; i < memWrites.length; i++) {
    stmts.push({ kind: "havocMem", access: memWrites[i] as MemAccess, reason });
  }
  if (insn.flagEffect !== "none") {
    stmts.push({ kind: "havocFlags", effect: insn.flagEffect, reason });
  }
  if (
    insn.opClass === "syscall" ||
    insn.opClass === "barrier" ||
    insn.opClass === "atomic" ||
    insn.opClass === "sysreg" ||
    insn.opClass === "pac" ||
    (insn.opClass === "ret" && insn.opName !== "ret")
  ) {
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

function makeExact(insn: DecodedInsn, stmts: Arm64Stmt[]): LiftedArm64Insn {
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

/** Extracts the exact 64-bit immediate of an A64 logical-immediate instruction word. */
function decodeLogicalImmWord(word: number, width: Arm64Width): U64Word | null {
  const N = wBit(word, 22);
  const immr = wBits(word, 21, 16);
  const imms = wBits(word, 15, 10);
  if (!decodeBitmasks(N, imms, immr, true, width === 64, WMASK_BUF, TMASK_BUF)) {
    return null;
  }
  return u64FromLoHi(WMASK_BUF[0] as number, width === 64 ? (WMASK_BUF[1] as number) : 0);
}

function hasNonGprArm64Reg(regs: readonly string[]): boolean {
  for (let i = 0; i < regs.length; i++) {
    const norm = arm64NormalizeReg(regs[i] as string);
    if (norm !== "xzr" && arm64GprIndex(norm) < 0) return true;
  }
  return false;
}

function readVec(reg: number): Arm64VecExpr {
  return { kind: "readVec", reg: reg & 31 };
}

function decodeModImm128(q: 0 | 1, op: number, cmode: number, imm8: number): { w0: number; w1: number; w2: number; w3: number } | null {
  if (cmode === 15) return null; // FP FMOV immediate stays havoc
  let lo0 = 0;
  let hi0 = 0;
  if (cmode === 14) {
    if (op === 0) {
      const b = imm8 & 0xff;
      const w = (b | (b << 8) | (b << 16) | (b << 24)) >>> 0;
      lo0 = w;
      hi0 = w;
    } else {
      let lo = 0;
      let hi = 0;
      for (let i = 0; i < 4; i++) {
        if (((imm8 >>> i) & 1) !== 0) lo = (lo | (0xff << (i * 8))) >>> 0;
        if (((imm8 >>> (i + 4)) & 1) !== 0) hi = (hi | (0xff << (i * 8))) >>> 0;
      }
      lo0 = lo >>> 0;
      hi0 = hi >>> 0;
    }
  } else if (cmode <= 7) {
    const shift = ((cmode >>> 1) & 3) * 8;
    const raw = (imm8 << shift) >>> 0;
    const w = op === 1 && (cmode & 1) === 0 ? (~raw) >>> 0 : raw;
    lo0 = w;
    hi0 = w;
  } else if (cmode <= 11) {
    const shift = ((cmode >>> 1) & 1) * 8;
    const raw16 = ((imm8 << shift) & 0xffff) >>> 0;
    const h = op === 1 && (cmode & 1) === 0 ? ((~raw16) & 0xffff) >>> 0 : raw16;
    const w = (h | (h << 16)) >>> 0;
    lo0 = w;
    hi0 = w;
  } else {
    // cmode 12 (MSL #8) or 13 (MSL #16)
    const onesShift = cmode === 12 ? 8 : 16;
    const raw = (((imm8 << onesShift) | ((1 << onesShift) - 1)) >>> 0);
    const w = op === 1 ? (~raw) >>> 0 : raw;
    lo0 = w;
    hi0 = w;
  }
  return q === 1 ? { w0: lo0, w1: hi0, w2: lo0, w3: hi0 } : { w0: lo0, w1: hi0, w2: 0, w3: 0 };
}

/**
 * Lifts integer AArch64 Advanced SIMD (NEON) instructions and SIMD memory forms into exact IR.
 * Returns `null` for floating-point NEON/FP instructions so they stay in the `havoc` tier.
 */
function liftArm64Neon(insn: DecodedInsn, word: number): LiftedArm64Insn | null {
  // Refuse all floating-point instruction classes fail-closed.
  if (
    insn.opClass === "neon_fp_arith" ||
    insn.opClass === "neon_cvt" ||
    insn.opClass === "neon_cmovcc"
  ) {
    return null;
  }
  if (insn.opClass === "neon_cmp" && (insn.opName.startsWith("fcm") || insn.opName.startsWith("fac"))) {
    return null;
  }

  // Advanced SIMD LD1 / ST1 multiple structures (1..4 regs, base or post-index)
  if ((insn.opName === "ld1" || insn.opName === "st1") && insn.memAccess.length === 1) {
    const qBit = wBit(word, 30);
    const isPost = wBit(word, 23) === 1;
    const isLoad = wBit(word, 22) === 1;
    const rm = wBits(word, 20, 16);
    const opcode = wBits(word, 15, 12);
    const rn = wBits(word, 9, 5);
    const rt = wBits(word, 4, 0);
    const nregs: 1 | 2 | 3 | 4 | 0 = opcode === 7 ? 1 : opcode === 10 ? 2 : opcode === 6 ? 3 : opcode === 2 ? 4 : 0;
    if (nregs === 0) return null;
    const bytesPerReg: 8 | 16 = qBit === 1 ? 16 : 8;
    const baseReg = arm64GprName(rn, true, true);
    const reqAlign: 1 | 16 = rn === 31 ? 16 : 1;
    const addr = memToArm64Addr(insn.memAccess[0] as MemAccess, insn.offset);
    const stmts: Arm64Stmt[] = [
      isLoad
        ? { kind: "loadVecMulti", baseReg: rt, nregs, bytesPerReg, addr, requiredAlign: reqAlign }
        : { kind: "storeVecMulti", baseReg: rt, nregs, bytesPerReg, addr, requiredAlign: reqAlign },
    ];
    if (isPost) {
      const deltaExpr: Arm64Expr =
        rm === 31
          ? { kind: "const", width: 64, value: u64FromSignedInt(nregs * bytesPerReg) }
          : regExpr(arm64GprName(rm, true, false), 64);
      stmts.push({
        kind: "writeReg",
        place: makePlace(baseReg, 64),
        value: { kind: "binop", op: "add", width: 64, a: regExpr(baseReg, 64), b: deltaExpr },
      });
    }
    return makeExact(insn, stmts);
  }

  // Advanced SIMD LD1R replicate
  if (insn.opName === "ld1r" && insn.memAccess.length === 1) {
    const qBit = wBit(word, 30) as 0 | 1;
    const isPost = wBit(word, 23) === 1;
    const rm = wBits(word, 20, 16);
    const size = wBits(word, 11, 10);
    const rn = wBits(word, 9, 5);
    const rt = wBits(word, 4, 0);
    const elemBytes = (1 << size) as 1 | 2 | 4 | 8;
    const baseReg = arm64GprName(rn, true, true);
    const reqAlign: 1 | 16 = rn === 31 ? 16 : 1;
    const addr = memToArm64Addr(insn.memAccess[0] as MemAccess, insn.offset);
    const stmts: Arm64Stmt[] = [
      { kind: "writeVec", reg: rt, value: { kind: "vecLd1r", addr, elemBytes, q: qBit, requiredAlign: reqAlign } },
    ];
    if (isPost) {
      const deltaExpr: Arm64Expr =
        rm === 31
          ? { kind: "const", width: 64, value: u64FromSignedInt(elemBytes) }
          : regExpr(arm64GprName(rm, true, false), 64);
      stmts.push({
        kind: "writeReg",
        place: makePlace(baseReg, 64),
        value: { kind: "binop", op: "add", width: 64, a: regExpr(baseReg, 64), b: deltaExpr },
      });
    }
    return makeExact(insn, stmts);
  }

  // SIMD Load/Store pair (`ldp`/`stp`/`ldnp`/`stnp` s/d/q)
  if (
    insn.opClass === "neon_mov" &&
    (insn.opName === "ldp" || insn.opName === "stp" || insn.opName === "ldnp" || insn.opName === "stnp") &&
    insn.memAccess.length === 2
  ) {
    const m0 = insn.memAccess[0] as MemAccess;
    const m1 = insn.memAccess[1] as MemAccess;
    const bytes = m0.width as 4 | 8 | 16;
    const rt = wBits(word, 4, 0);
    const rt2 = wBits(word, 14, 10);
    const rn = wBits(word, 9, 5);
    const baseReg = arm64GprName(rn, true, true);
    const reqAlign: 1 | 16 = rn === 31 ? 16 : 1;
    const a0 = memToArm64Addr(m0, insn.offset);
    const a1 = memToArm64Addr(m1, insn.offset);
    const stmts: Arm64Stmt[] = [];
    if (insn.opName === "ldp" || insn.opName === "ldnp") {
      stmts.push({ kind: "writeVec", reg: rt, value: { kind: "vecLoad", addr: a0, bytes, requiredAlign: reqAlign } });
      stmts.push({ kind: "writeVec", reg: rt2, value: { kind: "vecLoad", addr: a1, bytes, requiredAlign: reqAlign } });
    } else {
      stmts.push({ kind: "storeVec", addr: a0, bytes, value: readVec(rt), requiredAlign: reqAlign });
      stmts.push({ kind: "storeVec", addr: a1, bytes, value: readVec(rt2), requiredAlign: reqAlign });
    }
    if ((insn.writeback === "pre" || insn.writeback === "post") && insn.immediate !== null) {
      stmts.push({
        kind: "writeReg",
        place: makePlace(baseReg, 64),
        value: {
          kind: "binop",
          op: "add",
          width: 64,
          a: regExpr(baseReg, 64),
          b: { kind: "const", width: 64, value: u64FromSignedInt(insn.immediate) },
        },
      });
    }
    return makeExact(insn, stmts);
  }

  // SIMD Load/Store single register (`ldr`/`str`/`ldur`/`stur` b/h/s/d/q)
  if (
    insn.opClass === "neon_mov" &&
    (insn.opName === "ldr" || insn.opName === "str" || insn.opName === "ldur" || insn.opName === "stur") &&
    insn.memAccess.length === 1
  ) {
    const m = insn.memAccess[0] as MemAccess;
    const bytes = m.width as 1 | 2 | 4 | 8 | 16;
    const rt = wBits(word, 4, 0);
    const rn = wBits(word, 9, 5);
    const baseReg = arm64GprName(rn, true, true);
    const reqAlign: 1 | 16 = rn === 31 ? 16 : 1;
    let indexExtend: Arm64ExtendKind | null = null;
    if (m.index !== null) {
      const opt = wBits(word, 15, 13);
      if (opt === 2) indexExtend = "uxtw";
      else if (opt === 3) indexExtend = "uxtx";
      else if (opt === 6) indexExtend = "sxtw";
      else if (opt === 7) indexExtend = "sxtx";
    }
    const addr = memToArm64Addr(m, insn.offset, indexExtend);
    const stmts: Arm64Stmt[] = [];
    if (m.kind === "read") {
      stmts.push({ kind: "writeVec", reg: rt, value: { kind: "vecLoad", addr, bytes, requiredAlign: reqAlign } });
    } else {
      stmts.push({ kind: "storeVec", addr, bytes, value: readVec(rt), requiredAlign: reqAlign });
    }
    if ((insn.writeback === "pre" || insn.writeback === "post") && insn.immediate !== null) {
      stmts.push({
        kind: "writeReg",
        place: makePlace(baseReg, 64),
        value: {
          kind: "binop",
          op: "add",
          width: 64,
          a: regExpr(baseReg, 64),
          b: { kind: "const", width: 64, value: u64FromSignedInt(insn.immediate) },
        },
      });
    }
    return makeExact(insn, stmts);
  }

  // Scalar FMOV GPR <-> FP/SIMD bitcast (exact bit transfer, no FP arithmetic)
  if (wBits(word, 30, 24) === 0x1e && wBit(word, 21) === 1 && wBits(word, 15, 10) === 0) {
    const sf = wBit(word, 31);
    const ftype = wBits(word, 23, 22);
    const rmode = wBits(word, 20, 19);
    const opcode = wBits(word, 18, 16);
    const rn = wBits(word, 9, 5);
    const rd = wBits(word, 4, 0);
    if (rmode === 1 && ftype === 2 && sf === 1 && (opcode === 6 || opcode === 7)) {
      if (opcode === 6) {
        // FMOV Xd, Vn.D[1]
        const dst = makePlace(arm64GprName(rd, true, false), 64);
        return makeExact(insn, [
          { kind: "writeReg", place: dst, value: { kind: "vecExtractGpr", src: readVec(rn), size: 3, idx: 1, signed: false, width: 64 } },
        ]);
      }
      // FMOV Vd.D[1], Xn
      return makeExact(insn, [
        { kind: "writeVec", reg: rd, value: { kind: "vecSetHi64", dst: readVec(rd), hi64: regExpr(arm64GprName(rn, true, false), 64) } },
      ]);
    }
    if (rmode === 0 && (opcode === 6 || opcode === 7) && (ftype === 0 || ftype === 1)) {
      const is64 = ftype === 1;
      if ((sf === 1) !== is64) return null;
      if (opcode === 6) {
        // FMOV Wd/Xd, Sn/Dn
        const dst = makePlace(arm64GprName(rd, is64, false), is64 ? 64 : 32);
        return makeExact(insn, [
          {
            kind: "writeReg",
            place: dst,
            value: { kind: "vecExtractGpr", src: readVec(rn), size: is64 ? 3 : 2, idx: 0, signed: false, width: is64 ? 64 : 32 },
          },
        ]);
      }
      // FMOV Sd/Dd, Wn/Xn
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: rd,
          value: { kind: "vecFromGpr", val: regExpr(arm64GprName(rn, is64, false), is64 ? 64 : 32), bytes: is64 ? 8 : 4 },
        },
      ]);
    }
    return null;
  }

  // Scalar ADDP Dd, Vn.2D: 0101 1110 1111 0001 1011 10 Rn Rd
  if (((word & 0xfffffc00) >>> 0) === 0x5ef1b800) {
    const rn = wBits(word, 9, 5);
    const rd = wBits(word, 4, 0);
    return makeExact(insn, [{ kind: "writeVec", reg: rd, value: { kind: "vecScalarAddp", a: readVec(rn) } }]);
  }

  // Advanced SIMD vector encodings: bit 31 = 0, bits[28:24] = 01110
  if (wBit(word, 31) === 0 && wBits(word, 28, 24) === 0x0e) {
    const q = wBit(word, 30) as 0 | 1;
    const uBit = wBit(word, 29);
    const size = wBits(word, 23, 22) as 0 | 1 | 2 | 3;
    const rm = wBits(word, 20, 16);
    const rn = wBits(word, 9, 5);
    const rd = wBits(word, 4, 0);

    // Three same: bit 21 = 1, bit 10 = 1
    if (wBit(word, 21) === 1 && wBit(word, 10) === 1) {
      const opcode = wBits(word, 15, 11);
      if (opcode === 3) {
        const op: Arm64VecBitwiseOp =
          uBit === 0
            ? size === 0 ? "and" : size === 1 ? "bic" : size === 2 ? "orr" : "orn"
            : size === 0 ? "eor" : size === 1 ? "bsl" : size === 2 ? "bit" : "bif";
        const needsC = op === "bsl" || op === "bit" || op === "bif";
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: rd,
            value: needsC
              ? { kind: "vecBitwise", op, a: readVec(rn), b: readVec(rm), c: readVec(rd), q }
              : { kind: "vecBitwise", op, a: readVec(rn), b: readVec(rm), q },
          },
        ]);
      }
      if (opcode === 6 || opcode === 7 || opcode === 17) {
        if (size === 3 && q === 0) return null;
        const cmpOp: Arm64VecCmpOp =
          opcode === 6 ? (uBit === 0 ? "cmgt" : "cmhi") : opcode === 7 ? (uBit === 0 ? "cmge" : "cmhs") : uBit === 1 ? "cmeq" : "cmtst";
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecCmp", op: cmpOp, a: readVec(rn), b: readVec(rm), size, q } },
        ]);
      }
      if (opcode === 16 || (opcode === 23 && uBit === 0) || opcode === 1 || opcode === 5) {
        if (size === 3 && q === 0) return null;
        const arithOp: Arm64VecArithOp =
          opcode === 16
            ? (uBit === 0 ? "add" : "sub")
            : opcode === 23
              ? "addp"
              : opcode === 1
                ? (uBit === 0 ? "sqadd" : "uqadd")
                : (uBit === 0 ? "sqsub" : "uqsub");
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecArith", op: arithOp, a: readVec(rn), b: readVec(rm), size, q } },
        ]);
      }
      if (size <= 2 && (opcode === 12 || opcode === 13 || opcode === 14 || opcode === 18 || (opcode === 19 && uBit === 0))) {
        const arithOp: Arm64VecArithOp =
          opcode === 12
            ? (uBit === 0 ? "smax" : "umax")
            : opcode === 13
              ? (uBit === 0 ? "smin" : "umin")
              : opcode === 14
                ? (uBit === 0 ? "sabd" : "uabd")
                : opcode === 19
                  ? "mul"
                  : (uBit === 0 ? "mla" : "mls");
        const needsC = arithOp === "mla" || arithOp === "mls";
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: rd,
            value: needsC
              ? { kind: "vecArith", op: arithOp, a: readVec(rn), b: readVec(rm), c: readVec(rd), size, q }
              : { kind: "vecArith", op: arithOp, a: readVec(rn), b: readVec(rm), size, q },
          },
        ]);
      }
      return null;
    }

    // Three different: bit 21 = 1, bits[11:10] = 00
    if (wBit(word, 21) === 1 && wBits(word, 11, 10) === 0) {
      const opcode = wBits(word, 15, 12);
      if (size <= 2 && (opcode === 0 || opcode === 1)) {
        const srcSize = size as 0 | 1 | 2;
        const op: "saddl" | "uaddl" | "saddw" | "uaddw" =
          opcode === 0 ? (uBit === 0 ? "saddl" : "uaddl") : (uBit === 0 ? "saddw" : "uaddw");
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecWidenAdd", op, a: readVec(rn), b: readVec(rm), srcSize, q } },
        ]);
      }
      if (size <= 2 && (opcode === 8 || opcode === 10 || opcode === 12)) {
        const srcSize = size as 0 | 1 | 2;
        const op: "smull" | "umull" | "smlal" | "umlal" | "smlsl" | "umlsl" =
          opcode === 8
            ? (uBit === 0 ? "smlal" : "umlal")
            : opcode === 10
              ? (uBit === 0 ? "smlsl" : "umlsl")
              : (uBit === 0 ? "smull" : "umull");
        const needsAcc = opcode === 8 || opcode === 10;
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: rd,
            value: needsAcc
              ? { kind: "vecWidenMul", op, a: readVec(rn), b: readVec(rm), acc: readVec(rd), srcSize, q }
              : { kind: "vecWidenMul", op, a: readVec(rn), b: readVec(rm), srcSize, q },
          },
        ]);
      }
      return null;
    }

    // ARMv8.2-A DotProd vector (`sdot`/`udot`): bits[23:21] = 100 (size=2, bit21=0), bits[15:10] = 100101
    if (wBits(word, 23, 21) === 4 && wBits(word, 15, 10) === 0x25) {
      return makeExact(insn, [
        { kind: "writeVec", reg: rd, value: { kind: "vecDot", signed: uBit === 0, acc: readVec(rd), a: readVec(rn), b: readVec(rm), q } },
      ]);
    }

    // Copy: bits[23:21] = 000, bit 15 = 0, bit 10 = 1
    if (wBits(word, 23, 21) === 0 && wBit(word, 15) === 0 && wBit(word, 10) === 1) {
      const imm5 = wBits(word, 20, 16);
      const imm4 = wBits(word, 14, 11);
      if (imm5 === 0) return null;
      const sz = (imm5 & 1) !== 0 ? 0 : (imm5 & 2) !== 0 ? 1 : (imm5 & 4) !== 0 ? 2 : 3;
      const idx = imm5 >>> (sz + 1);
      if (uBit === 1 && q === 1) {
        const srcIdx = imm4 >>> sz;
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecInsElem", dst: readVec(rd), src: readVec(rn), dstIdx: idx, srcIdx, size: sz } },
        ]);
      }
      if (uBit === 0 && imm4 === 0) {
        if (sz === 3 && q === 0) return null;
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecDupElem", src: readVec(rn), srcIdx: idx, size: sz, q } },
        ]);
      }
      if (uBit === 0 && imm4 === 1) {
        if (sz === 3 && q === 0) return null;
        const gprW: Arm64Width = sz === 3 ? 64 : 32;
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecDupGpr", src: regExpr(arm64GprName(rn, sz === 3, false), gprW), size: sz, q } },
        ]);
      }
      if (uBit === 0 && imm4 === 3 && q === 1) {
        const gprW: Arm64Width = sz === 3 ? 64 : 32;
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecInsGpr", dst: readVec(rd), src: regExpr(arm64GprName(rn, sz === 3, false), gprW), dstIdx: idx, size: sz } },
        ]);
      }
      if (uBit === 0 && (imm4 === 5 || imm4 === 7)) {
        const signed = imm4 === 5;
        const is64 = q === 1;
        const dst = makePlace(arm64GprName(rd, is64, false), is64 ? 64 : 32);
        return makeExact(insn, [
          { kind: "writeReg", place: dst, value: { kind: "vecExtractGpr", src: readVec(rn), size: sz, idx, signed, width: is64 ? 64 : 32 } },
        ]);
      }
      return null;
    }

    // Permute (UZP1/TRN1/ZIP1/UZP2/TRN2/ZIP2): bit 29=0, bit 21=0, bit 15=0, bits[11:10]=10
    if (uBit === 0 && wBit(word, 21) === 0 && wBit(word, 15) === 0 && wBits(word, 11, 10) === 2) {
      const opcode = wBits(word, 14, 12);
      if (size === 3 && q === 0) return null;
      const permMap: Record<number, Arm64VecPermOp> = { 1: "uzp1", 2: "trn1", 3: "zip1", 5: "uzp2", 6: "trn2", 7: "zip2" };
      const permOp = permMap[opcode];
      if (permOp === undefined) return null;
      return makeExact(insn, [
        { kind: "writeVec", reg: rd, value: { kind: "vecPerm", op: permOp, a: readVec(rn), b: readVec(rm), size, q } },
      ]);
    }

    // EXT: bit 29=1, bits[23:21]=000, bit 15=0, bit 10=0
    if (uBit === 1 && wBits(word, 23, 21) === 0 && wBit(word, 15) === 0 && wBit(word, 10) === 0) {
      const imm4 = wBits(word, 14, 11);
      if (q === 0 && imm4 >= 8) return null;
      return makeExact(insn, [
        { kind: "writeVec", reg: rd, value: { kind: "vecExt", a: readVec(rn), b: readVec(rm), imm4, q } },
      ]);
    }

    // TBL / TBX: bit 29=0, bits[23:21]=000, bit 15=0, bits[11:10]=00
    if (uBit === 0 && wBits(word, 23, 21) === 0 && wBit(word, 15) === 0 && wBits(word, 11, 10) === 0) {
      const len = (wBits(word, 14, 13) + 1) as 1 | 2 | 3 | 4;
      const isTbx = wBit(word, 12) === 1;
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: rd,
          value: isTbx
            ? { kind: "vecTbl", baseReg: rn, len, idx: readVec(rm), fallback: readVec(rd), q }
            : { kind: "vecTbl", baseReg: rn, len, idx: readVec(rm), q },
        },
      ]);
    }

    // Two-register misc: bits[21:17] = 10000, bits[11:10] = 10
    if (wBits(word, 21, 17) === 0x10 && wBits(word, 11, 10) === 2) {
      const opcode = wBits(word, 16, 12);
      if (uBit === 0 && opcode === 0 && size <= 2) {
        return makeExact(insn, [{ kind: "writeVec", reg: rd, value: { kind: "vecRev", op: "rev64", a: readVec(rn), size: size as 0 | 1 | 2, q } }]);
      }
      if (uBit === 1 && opcode === 0 && size <= 1) {
        return makeExact(insn, [{ kind: "writeVec", reg: rd, value: { kind: "vecRev", op: "rev32", a: readVec(rn), size: size as 0 | 1, q } }]);
      }
      if (uBit === 0 && opcode === 1 && size === 0) {
        return makeExact(insn, [{ kind: "writeVec", reg: rd, value: { kind: "vecRev", op: "rev16", a: readVec(rn), size: 0, q } }]);
      }
      if (opcode === 5 && size === 0) {
        if (uBit === 0) {
          return makeExact(insn, [{ kind: "writeVec", reg: rd, value: { kind: "vecArith", op: "cnt", a: readVec(rn), size: 0, q } }]);
        }
        return makeExact(insn, [{ kind: "writeVec", reg: rd, value: { kind: "vecBitwise", op: "mvn", a: readVec(rn), q } }]);
      }
      if ((opcode === 2 || opcode === 6) && size <= 2) {
        const srcSize = size as 0 | 1 | 2;
        const accumulate = opcode === 6;
        const op = accumulate
          ? (uBit === 0 ? "sadalp" : "uadalp")
          : (uBit === 0 ? "saddlp" : "uaddlp");
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: rd,
            value: accumulate
              ? { kind: "vecPairwiseLong", op, a: readVec(rn), dst: readVec(rd), size: srcSize, q }
              : { kind: "vecPairwiseLong", op, a: readVec(rn), size: srcSize, q },
          },
        ]);
      }
      if (uBit === 0 && opcode === 18 && size <= 2) {
        const dstSize = size as 0 | 1 | 2;
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: rd,
            value:
              q === 1
                ? { kind: "vecNarrow", op: "xtn", a: readVec(rn), dst: readVec(rd), dstSize, shift: 0, q: 1 }
                : { kind: "vecNarrow", op: "xtn", a: readVec(rn), dstSize, shift: 0, q: 0 },
          },
        ]);
      }
      if (uBit === 1 && opcode === 19 && size <= 2) {
        const srcSize = size as 0 | 1 | 2;
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: rd,
            value: { kind: "vecWidenShift", op: "shll", a: readVec(rn), srcSize, shift: 8 << srcSize, q },
          },
        ]);
      }
      if (size === 3 && q === 0) return null;
      if (opcode === 11) {
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecArith", op: uBit === 0 ? "abs" : "neg", a: readVec(rn), size, q } },
        ]);
      }
      if (opcode === 8 || opcode === 9 || (opcode === 10 && uBit === 0)) {
        const cmpOp: Arm64VecCmpOp =
          opcode === 8 ? (uBit === 0 ? "cmgt" : "cmge") : opcode === 9 ? (uBit === 0 ? "cmeq" : "cmle") : "cmlt";
        return makeExact(insn, [{ kind: "writeVec", reg: rd, value: { kind: "vecCmp", op: cmpOp, a: readVec(rn), size, q } }]);
      }
      return null;
    }

    // Across lanes: bits[21:17] = 11000, bits[11:10] = 10
    if (wBits(word, 21, 17) === 0x18 && wBits(word, 11, 10) === 2) {
      const opcode = wBits(word, 16, 12);
      if (!(size === 0 || size === 1 || (size === 2 && q === 1))) return null;
      let acOp: Arm64VecAcrossOp | null = null;
      if (opcode === 3) acOp = uBit === 0 ? "saddlv" : "uaddlv";
      else if (opcode === 10) acOp = uBit === 0 ? "smaxv" : "umaxv";
      else if (opcode === 26) acOp = uBit === 0 ? "sminv" : "uminv";
      else if (opcode === 27 && uBit === 0) acOp = "addv";
      if (acOp === null) return null;
      return makeExact(insn, [{ kind: "writeVec", reg: rd, value: { kind: "vecAcross", op: acOp, a: readVec(rn), size, q } }]);
    }
  }

  // Advanced SIMD modified immediate & shift by immediate: bit 31=0, bits[28:23]=011110, bit 10=1
  if (wBit(word, 31) === 0 && wBits(word, 28, 23) === 0x1e && wBit(word, 10) === 1) {
    const q = wBit(word, 30) as 0 | 1;
    const uBit = wBit(word, 29);
    const immh = wBits(word, 22, 19);
    const immb = wBits(word, 18, 16);
    const rn = wBits(word, 9, 5);
    const rd = wBits(word, 4, 0);

    if (immh === 0) {
      // Modified immediate: MOVI / MVNI / ORR / BIC
      const cmode = wBits(word, 15, 12);
      const o2 = wBit(word, 11);
      if (o2 !== 0) return null;
      const imm8 = (immb << 5) | rn;
      const lit = decodeModImm128(q, uBit, cmode, imm8);
      if (lit === null) return null;
      const litExpr: Arm64VecExpr = { kind: "vecLit128", w0: lit.w0, w1: lit.w1, w2: lit.w2, w3: lit.w3 };
      if ((cmode <= 11) && (cmode & 1) === 1) {
        return makeExact(insn, [
          { kind: "writeVec", reg: rd, value: { kind: "vecBitwise", op: uBit === 0 ? "orr" : "bic", a: readVec(rd), b: litExpr, q } },
        ]);
      }
      return makeExact(insn, [{ kind: "writeVec", reg: rd, value: litExpr }]);
    }

    const opcode = wBits(word, 15, 11);
    const immhb = (immh << 3) | immb;
    if (opcode === 16 && uBit === 0 && (immh & 8) === 0) {
      // SHRN / SHRN2
      const dstSize: 0 | 1 | 2 = (immh & 4) !== 0 ? 2 : (immh & 2) !== 0 ? 1 : 0;
      const esize = 8 << dstSize;
      const shift = 2 * esize - immhb;
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: rd,
          value:
            q === 1
              ? { kind: "vecNarrow", op: "shrn", a: readVec(rn), dst: readVec(rd), dstSize, shift, q: 1 }
              : { kind: "vecNarrow", op: "shrn", a: readVec(rn), dstSize, shift, q: 0 },
        },
      ]);
    }
    if (opcode === 20 && (immh & 8) === 0) {
      // SSHLL / SSHLL2 / SXTL / SXTL2 (U=0) and USHLL / USHLL2 / UXTL / UXTL2 (U=1)
      const srcSize: 0 | 1 | 2 = (immh & 4) !== 0 ? 2 : (immh & 2) !== 0 ? 1 : 0;
      const esize = 8 << srcSize;
      const shift = immhb - esize;
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: rd,
          value: { kind: "vecWidenShift", op: uBit === 0 ? "sshll" : "ushll", a: readVec(rn), srcSize, shift, q },
        },
      ]);
    }
    if ((immh & 8) !== 0 && q === 0) return null;
    const sz: 0 | 1 | 2 | 3 = (immh & 8) !== 0 ? 3 : (immh & 4) !== 0 ? 2 : (immh & 2) !== 0 ? 1 : 0;
    const esize = 8 << sz;
    let shOp: Arm64VecShiftImmOp | null = null;
    let shift = 0;
    let readsDst = false;
    if (opcode === 10 && uBit === 0) { shOp = "shl"; shift = immhb - esize; }
    else if (opcode === 10 && uBit === 1) { shOp = "sli"; shift = immhb - esize; readsDst = true; }
    else if (opcode === 8 && uBit === 1) { shOp = "sri"; shift = 2 * esize - immhb; readsDst = true; }
    else if (opcode === 2) { shOp = uBit === 0 ? "ssra" : "usra"; shift = 2 * esize - immhb; readsDst = true; }
    else if (opcode === 0) { shOp = uBit === 0 ? "sshr" : "ushr"; shift = 2 * esize - immhb; }
    if (shOp === null) return null;
    return makeExact(insn, [
      {
        kind: "writeVec",
        reg: rd,
        value: readsDst
          ? { kind: "vecShiftImm", op: shOp, a: readVec(rn), dst: readVec(rd), size: sz, shift, q }
          : { kind: "vecShiftImm", op: shOp, a: readVec(rn), size: sz, shift, q },
      },
    ]);
  }

  return null;
}

/** Lifts one decoded AArch64 instruction into `exact` or explicit `havoc` IR. */
export function liftArm64Insn(insn: DecodedInsn): LiftedArm64Insn {
  const word = parseArm64WordHex(insn.bytesHex);
  const nextOffset = insn.offset + insn.length;

  // Explicit havoc tier for syscalls, atomics, barriers, sysregs, and PAC.
  if (
    insn.opClass === "syscall" ||
    insn.opClass === "atomic" ||
    insn.opClass === "barrier" ||
    insn.opClass === "sysreg" ||
    insn.opClass === "pac"
  ) {
    return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
  }

  // NEON / SIMD / FP instructions: lift integer NEON exact, keep FP NEON havoc.
  if (
    insn.opClass.startsWith("neon_") ||
    insn.opWidth === 128 ||
    insn.srcWidth === 128 ||
    hasNonGprArm64Reg(insn.writesRegs) ||
    hasNonGprArm64Reg(insn.readsRegs)
  ) {
    const neonLifted = liftArm64Neon(insn, word);
    if (neonLifted !== null) return neonLifted;
    return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
  }

  // No-ops, hints, BTI landing pads
  if (insn.opClass === "nop" || insn.opClass === "hint" || insn.opClass === "bti") {
    return makeExact(insn, [{ kind: "nop" }]);
  }

  // No-fault cache prefetches (`prfm`/`prfum`): architectural no-op that reads its address register(s).
  if (insn.opClass === "prefetch") {
    const stmts: Arm64Stmt[] = [];
    for (let i = 0; i < insn.readsRegs.length; i++) {
      const r = insn.readsRegs[i] as string;
      const w: Arm64Width = r.startsWith("w") ? 32 : 64;
      stmts.push({ kind: "let", id: i, width: w, expr: regExpr(r, w) });
    }
    stmts.push({ kind: "nop" });
    return makeExact(insn, stmts);
  }

  // Control flow: `ret`, `b`, `bl`, `b.cc`, `cbz`/`cbnz`, `tbz`/`tbnz`
  if (insn.opClass === "ret") {
    if (insn.opName !== "ret") {
      // Authenticated returns (`retaa`/`retab`) stay in the havoc tier because the
      // authentication itself is unmodeled, but they still restore the frame: the `ret`
      // statement keeps them subject to the return-discipline checks instead of letting
      // them slip through as a bare side effect.
      const havoc = liftHavoc(insn, `pac-ret:${insn.opName}`);
      return { ...havoc, stmts: [{ kind: "ret", reg: makePlace("x30", 64) }, ...havoc.stmts] };
    }
    const rn = insn.srcReg ?? "x30";
    return makeExact(insn, [{ kind: "ret", reg: makePlace(rn, 64) }]);
  }
  if (insn.opClass === "jmp" && insn.branchTarget !== null) {
    return makeExact(insn, [{ kind: "branch", target: insn.branchTarget }]);
  }
  if (insn.opClass === "jmp_indirect") {
    if (insn.srcReg !== null) {
      return makeExact(insn, [{ kind: "branchIndirect", reg: makePlace(insn.srcReg, 64) }]);
    }
    return liftHavoc(insn, "unmodeled:jmp_indirect");
  }
  if (insn.opClass === "call" && insn.branchTarget !== null) {
    return makeExact(insn, [{ kind: "call", target: insn.branchTarget, returnOffset: nextOffset }]);
  }
  if (insn.opClass === "jcc" && insn.branchTarget !== null) {
    if (insn.opName.startsWith("b.") && insn.condition !== null) {
      return makeExact(insn, [
        { kind: "branchCond", cc: insn.condition, target: insn.branchTarget, fallthrough: nextOffset },
      ]);
    }
    if ((insn.opName === "cbz" || insn.opName === "cbnz") && insn.srcReg !== null) {
      const w: Arm64Width = insn.opWidth === 32 ? 32 : 64;
      return makeExact(insn, [
        {
          kind: "branchZero",
          width: w,
          nonZero: insn.opName === "cbnz",
          reg: makePlace(insn.srcReg, w),
          target: insn.branchTarget,
          fallthrough: nextOffset,
        },
      ]);
    }
    if ((insn.opName === "tbz" || insn.opName === "tbnz") && insn.srcReg !== null) {
      const b5 = wBit(word, 31);
      const b40 = wBits(word, 23, 19);
      const bitPos = (b5 << 5) | b40;
      const w: Arm64Width = b5 === 1 ? 64 : 32;
      return makeExact(insn, [
        {
          kind: "branchBit",
          nonZero: insn.opName === "tbnz",
          bit: bitPos,
          reg: makePlace(insn.srcReg, w),
          target: insn.branchTarget,
          fallthrough: nextOffset,
        },
      ]);
    }
    return liftHavoc(insn, `unmodeled:jcc/${insn.opName}`);
  }

  // `adr` / `adrp`
  if (insn.opClass === "adr" && insn.dstReg !== null) {
    const isPage = insn.opName === "adrp";
    const immlo = wBits(word, 30, 29);
    const immhi = wBits(word, 23, 5);
    const rawImm21 = wSignExtend((immhi << 2) | immlo, 21);
    const disp = isPage ? rawImm21 * 4096 : rawImm21;
    const dst = makePlace(insn.dstReg, 64);
    return makeExact(insn, [
      { kind: "writeReg", place: dst, value: { kind: "pcAddr", pcOffset: insn.offset, disp, pageAlign: isPage } },
    ]);
  }

  // PC-relative literal load (`ldr` / `ldrsw` literal)
  if (insn.opClass === "ldr_lit" && insn.dstReg !== null && insn.memAccess.length === 1) {
    const m = insn.memAccess[0] as MemAccess;
    const w: Arm64Width = insn.opWidth === 32 ? 32 : 64;
    const signed = insn.opName === "ldrsw";
    const dst = makePlace(insn.dstReg, w);
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: dst,
        value: { kind: "load", addr: memToArm64Addr(m, insn.offset), width: m.width, signed, resultWidth: w },
      },
    ]);
  }

  // Memory pair (`ldp`, `ldpsw`, `stp`, `ldnp`, `stnp`)
  if (
    (insn.opName === "ldp" ||
      insn.opName === "ldpsw" ||
      insn.opName === "stp" ||
      insn.opName === "ldnp" ||
      insn.opName === "stnp") &&
    insn.memAccess.length === 2
  ) {
    const m0 = insn.memAccess[0] as MemAccess;
    const m1 = insn.memAccess[1] as MemAccess;
    const opc = wBits(word, 31, 30);
    const is64 = opc !== 0;
    const w: Arm64Width = is64 ? 64 : 32;
    const signed = insn.opName === "ldpsw";
    const rt = wBits(word, 4, 0);
    const rt2 = wBits(word, 14, 10);
    const rn = wBits(word, 9, 5);
    const rtName = arm64GprName(rt, is64, false);
    const rt2Name = arm64GprName(rt2, is64, false);
    const baseName = arm64GprName(rn, true, true);
    const imm7 = wSignExtend(wBits(word, 21, 15), 7);
    const wbDelta = imm7 * m0.width;
    const addr0 = memToArm64Addr(m0, insn.offset);
    const addr1 = memToArm64Addr(m1, insn.offset);
    const stmts: Arm64Stmt[] = [];

    if (insn.opName === "stp" || insn.opName === "stnp") {
      stmts.push({ kind: "store", addr: addr0, width: m0.width, value: regExpr(rtName, w) });
      stmts.push({ kind: "store", addr: addr1, width: m1.width, value: regExpr(rt2Name, w) });
    } else {
      stmts.push({ kind: "let", id: 0, width: w, expr: { kind: "load", addr: addr0, width: m0.width, signed, resultWidth: w } });
      stmts.push({ kind: "let", id: 1, width: w, expr: { kind: "load", addr: addr1, width: m1.width, signed, resultWidth: w } });
      if (arm64NormalizeReg(rtName) !== "xzr") {
        stmts.push({ kind: "writeReg", place: makePlace(rtName, w), value: { kind: "tmp", id: 0, width: w } });
      }
      if (arm64NormalizeReg(rt2Name) !== "xzr") {
        stmts.push({ kind: "writeReg", place: makePlace(rt2Name, w), value: { kind: "tmp", id: 1, width: w } });
      }
    }
    if (insn.writeback === "pre" || insn.writeback === "post") {
      stmts.push({
        kind: "writeReg",
        place: makePlace(baseName, 64),
        value: {
          kind: "binop",
          op: "add",
          width: 64,
          a: regExpr(baseName, 64),
          b: { kind: "const", width: 64, value: u64FromSignedInt(wbDelta) },
        },
      });
    }
    return makeExact(insn, stmts);
  }

  // Single-register memory loads and stores (`ldr`, `ldur`, `ldrb`, `ldrh`, `ldrsb`, `ldrsh`, `ldrsw`, `str`, `stur`, `strb`, `strh`)
  if (insn.memAccess.length === 1) {
    const m = insn.memAccess[0] as MemAccess;
    const isLoad = m.kind === "read";
    const w: Arm64Width = insn.opWidth === 32 ? 32 : 64;
    const signed =
      insn.opName === "ldrsb" ||
      insn.opName === "ldrsh" ||
      insn.opName === "ldrsw" ||
      insn.opName === "ldursb" ||
      insn.opName === "ldursh" ||
      insn.opName === "ldursw";
    let indexExtend: Arm64ExtendKind | null = null;
    if (m.index !== null) {
      const opt = wBits(word, 15, 13);
      if (opt === 2) indexExtend = "uxtw";
      else if (opt === 3) indexExtend = "uxtx";
      else if (opt === 6) indexExtend = "sxtw";
      else if (opt === 7) indexExtend = "sxtx";
    }
    const addr = memToArm64Addr(m, insn.offset, indexExtend);
    const stmts: Arm64Stmt[] = [];

    if (isLoad) {
      const dst = insn.dstReg !== null ? makePlace(insn.dstReg, w) : null;
      stmts.push({
        kind: "let",
        id: 0,
        width: w,
        expr: { kind: "load", addr, width: m.width, signed, resultWidth: w },
      });
      if (dst !== null && dst.reg !== "xzr") {
        stmts.push({ kind: "writeReg", place: dst, value: { kind: "tmp", id: 0, width: w } });
      }
    } else {
      const srcName = insn.srcReg ?? "xzr";
      const srcW: Arm64Width = insn.srcWidth === 32 ? 32 : 64;
      stmts.push({ kind: "store", addr, width: m.width, value: regExpr(srcName, srcW) });
    }
    if ((insn.writeback === "pre" || insn.writeback === "post") && m.base !== null) {
      const imm9 = wSignExtend(wBits(word, 20, 12), 9);
      const basePlace = makePlace(m.base, 64);
      stmts.push({
        kind: "writeReg",
        place: basePlace,
        value: {
          kind: "binop",
          op: "add",
          width: 64,
          a: regExpr(m.base, 64),
          b: { kind: "const", width: 64, value: u64FromSignedInt(imm9) },
        },
      });
    }
    return makeExact(insn, stmts);
  }

  const w: Arm64Width = insn.opWidth === 32 ? 32 : 64;

  // `mov`, `movz`, `movn`, `movk`
  if (insn.opClass === "mov" && insn.dstReg !== null) {
    const dst = makePlace(insn.dstReg, w);
    if (insn.opName === "movk") {
      const hw = wBits(word, 22, 21);
      const imm16 = wBits(word, 20, 5);
      return makeExact(insn, [
        {
          kind: "writeReg",
          place: dst,
          value: { kind: "movk", width: w, shift: hw * 16, imm16, old: regExpr(insn.dstReg, w) },
        },
      ]);
    }
    if (insn.opName === "movz" || insn.opName === "movn") {
      if (insn.immediateLo !== null && insn.immediateHi !== null) {
        return makeExact(insn, [
          { kind: "writeReg", place: dst, value: { kind: "const", width: w, value: u64FromLoHi(insn.immediateLo, insn.immediateHi) } },
        ]);
      }
      const hw = wBits(word, 22, 21);
      const imm16 = wBits(word, 20, 5);
      const shift = hw * 16;
      let lo = shift < 32 ? ((imm16 << shift) >>> 0) : 0;
      let hi = shift >= 32 ? ((imm16 << (shift - 32)) >>> 0) : 0;
      if (insn.opName === "movn") {
        lo = (~lo) >>> 0;
        hi = w === 64 ? ((~hi) >>> 0) : 0;
      }
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: { kind: "const", width: w, value: u64FromLoHi(lo, hi) } },
      ]);
    }
    if (insn.srcReg !== null) {
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: regExpr(insn.srcReg, w) },
      ]);
    }
    // Logical-immediate `mov` alias (`orr Rd, xzr, #imm`)
    if (insn.immediateLo !== null && insn.immediateHi !== null) {
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: { kind: "const", width: w, value: u64FromLoHi(insn.immediateLo, insn.immediateHi) } },
      ]);
    }
    const logImm = decodeLogicalImmWord(word, w);
    if (logImm !== null) {
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: { kind: "const", width: w, value: logImm } },
      ]);
    }
    if (insn.immediate !== null) {
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: { kind: "const", width: w, value: u64FromSignedInt(insn.immediate) } },
      ]);
    }
    return liftHavoc(insn, `unmodeled:mov/${insn.opName}`);
  }

  // Register `movzx` (`uxtb`, `uxth`) & `movsx` (`sxtb`, `sxth`, `sxtw`)
  if ((insn.opClass === "movzx" || insn.opClass === "movsx") && insn.dstReg !== null && insn.srcReg !== null) {
    const dst = makePlace(insn.dstReg, w);
    const fromW: 8 | 16 | 32 =
      insn.opName === "uxtb" || insn.opName === "sxtb"
        ? 8
        : insn.opName === "uxth" || insn.opName === "sxth"
          ? 16
          : 32;
    const srcW: Arm64Width = insn.srcWidth === 32 ? 32 : 64;
    const ext: Arm64Expr =
      insn.opClass === "movzx"
        ? { kind: "zext", fromWidth: fromW, toWidth: w, x: regExpr(insn.srcReg, srcW) }
        : { kind: "sext", fromWidth: fromW, toWidth: w, x: regExpr(insn.srcReg, srcW) };
    return makeExact(insn, [{ kind: "writeReg", place: dst, value: ext }]);
  }

  // `unary` / `bitscan` / `bswap` / `bitops`: `neg`, `negs`, `mvn`, `clz`, `cls`, `rbit`, `rev`, `rev32`, `rev16`
  if (
    (insn.opClass === "unary" || insn.opClass === "bitscan" || insn.opClass === "bswap" || insn.opClass === "bitops") &&
    insn.dstReg !== null &&
    insn.srcReg !== null
  ) {
    const dst = makePlace(insn.dstReg, w);
    const srcExpr = applyModifier(regExpr(insn.srcReg, w), w, insn.src2Modifier);
    if (insn.opName === "neg" || insn.opName === "negs") {
      const zero: Arm64Expr = { kind: "const", width: w, value: u64FromLoHi(0, 0) };
      const stmts: Arm64Stmt[] = [
        { kind: "let", id: 0, width: w, expr: srcExpr },
        { kind: "let", id: 1, width: w, expr: { kind: "unop", op: "neg", width: w, x: { kind: "tmp", id: 0, width: w } } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
      ];
      if (insn.opName === "negs") {
        stmts.push({ kind: "setFlags", spec: { kind: "sub", width: w, lhs: zero, rhs: { kind: "tmp", id: 0, width: w }, summary: insn.flagEffect } });
      }
      return makeExact(insn, stmts);
    }
    const unOpMap: Record<string, Arm64UnOp> = {
      mvn: "not",
      clz: "clz",
      cls: "cls",
      rbit: "rbit",
      rev: "rev",
      rev32: "rev32",
      rev16: "rev16",
    };
    const uo = unOpMap[insn.opName];
    if (uo !== undefined) {
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: { kind: "unop", op: uo, width: w, x: srcExpr } },
      ]);
    }
    return liftHavoc(insn, `unmodeled:unary/${insn.opName}`);
  }

  // `alu`: `add`, `adds`, `sub`, `subs`, `and`, `ands`, `bic`, `bics`, `orr`, `orn`, `eor`, `eon`
  if (insn.opClass === "alu" && insn.dstReg !== null && insn.srcReg !== null) {
    const setsFlags = insn.opName.endsWith("s");
    const baseOp = (setsFlags ? insn.opName.slice(0, -1) : insn.opName) as Arm64BinOp;
    const dst = makePlace(insn.dstReg, w);
    const lhs = regExpr(insn.srcReg, w);
    let rhs: Arm64Expr | null = null;
    if (insn.srcReg2 !== null) {
      const src2W: Arm64Width = insn.srcReg2.startsWith("w") ? 32 : w;
      rhs = applyModifier(regExpr(insn.srcReg2, src2W), w, insn.src2Modifier);
    } else if (baseOp === "add" || baseOp === "sub") {
      const imm12 = wBits(word, 21, 10);
      const sh = wBit(word, 22);
      const val = sh === 1 ? (imm12 << 12) >>> 0 : imm12;
      rhs = { kind: "const", width: w, value: u64FromLoHi(val, 0) };
    } else if (insn.immediateLo !== null && insn.immediateHi !== null) {
      rhs = { kind: "const", width: w, value: u64FromLoHi(insn.immediateLo, insn.immediateHi) };
    } else {
      const logImm = decodeLogicalImmWord(word, w);
      if (logImm !== null) rhs = { kind: "const", width: w, value: logImm };
    }
    if (rhs !== null) {
      const stmts: Arm64Stmt[] = [
        { kind: "let", id: 0, width: w, expr: lhs },
        { kind: "let", id: 1, width: w, expr: rhs },
        { kind: "let", id: 2, width: w, expr: { kind: "binop", op: baseOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
      ];
      if (dst.reg !== "xzr") {
        stmts.push({ kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } });
      }
      if (setsFlags) {
        const spec: Arm64FlagSpec =
          baseOp === "add"
            ? { kind: "add", width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, summary: insn.flagEffect }
            : baseOp === "sub"
              ? { kind: "sub", width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, summary: insn.flagEffect }
              : { kind: "logic", width: w, result: { kind: "tmp", id: 2, width: w }, summary: insn.flagEffect };
        stmts.push({ kind: "setFlags", spec });
      }
      return makeExact(insn, stmts);
    }
    return liftHavoc(insn, `unmodeled:alu/${insn.opName}`);
  }

  // `alu_carry`: `adc`, `adcs`, `sbc`, `sbcs`, `ngc`, `ngcs`
  if (insn.opClass === "alu_carry" && insn.dstReg !== null) {
    const setsFlags = insn.opName.endsWith("s");
    const isSub = insn.opName.startsWith("sb") || insn.opName.startsWith("ng");
    const op: Arm64BinOp = isSub ? "sbc" : "adc";
    const dst = makePlace(insn.dstReg, w);
    const lhs: Arm64Expr =
      insn.opName.startsWith("ng")
        ? { kind: "const", width: w, value: u64FromLoHi(0, 0) }
        : regExpr(insn.srcReg ?? "xzr", w);
    const rhs: Arm64Expr =
      insn.opName.startsWith("ng")
        ? regExpr(insn.srcReg ?? "xzr", w)
        : regExpr(insn.srcReg2 ?? "xzr", w);
    const stmts: Arm64Stmt[] = [
      { kind: "let", id: 0, width: w, expr: lhs },
      { kind: "let", id: 1, width: w, expr: rhs },
      { kind: "let", id: 2, width: w, expr: { kind: "binop", op, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
    ];
    if (dst.reg !== "xzr") {
      stmts.push({ kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } });
    }
    if (setsFlags) {
      stmts.push({
        kind: "setFlags",
        spec: { kind: op, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, summary: insn.flagEffect },
      });
    }
    return makeExact(insn, stmts);
  }

  // `cmp` (`cmp`, `cmn`, `ccmp`, `ccmn`) & `test` (`tst`)
  if ((insn.opClass === "cmp" || insn.opClass === "test") && insn.srcReg !== null) {
    const lhs = regExpr(insn.srcReg, w);
    if ((insn.opName === "ccmp" || insn.opName === "ccmn") && insn.condition !== null) {
      const nzcvImm = wBits(word, 3, 0);
      const isImm = wBit(word, 11) === 1;
      const rhs: Arm64Expr = isImm
        ? { kind: "const", width: w, value: u64FromLoHi(wBits(word, 20, 16), 0) }
        : regExpr(insn.srcReg2 ?? "xzr", w);
      return makeExact(insn, [
        {
          kind: "setFlags",
          spec: { kind: "ccmp", op: insn.opName, width: w, cc: insn.condition, nzcvImm, lhs, rhs },
        },
      ]);
    }
    let rhs: Arm64Expr | null = null;
    if (insn.srcReg2 !== null) {
      const src2W: Arm64Width = insn.srcReg2.startsWith("w") ? 32 : w;
      rhs = applyModifier(regExpr(insn.srcReg2, src2W), w, insn.src2Modifier);
    } else if (insn.opClass === "cmp") {
      const imm12 = wBits(word, 21, 10);
      const sh = wBit(word, 22);
      const val = sh === 1 ? (imm12 << 12) >>> 0 : imm12;
      rhs = { kind: "const", width: w, value: u64FromLoHi(val, 0) };
    } else if (insn.immediateLo !== null && insn.immediateHi !== null) {
      rhs = { kind: "const", width: w, value: u64FromLoHi(insn.immediateLo, insn.immediateHi) };
    } else {
      const logImm = decodeLogicalImmWord(word, w);
      if (logImm !== null) rhs = { kind: "const", width: w, value: logImm };
    }
    if (rhs !== null) {
      if (insn.opClass === "test") {
        return makeExact(insn, [
          {
            kind: "setFlags",
            spec: {
              kind: "logic",
              width: w,
              result: { kind: "binop", op: "and", width: w, a: lhs, b: rhs },
              summary: insn.flagEffect,
            },
          },
        ]);
      }
      const kind = insn.opName === "cmn" ? "add" : "sub";
      return makeExact(insn, [
        { kind: "setFlags", spec: { kind, width: w, lhs, rhs, summary: insn.flagEffect } },
      ]);
    }
    return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
  }

  // `shift` (`lsl`, `lsr`, `asr`) & `rotate` (`ror`)
  if (
    (insn.opClass === "shift" || insn.opClass === "rotate") &&
    insn.dstReg !== null &&
    insn.srcReg !== null
  ) {
    const shOp = insn.opName as "lsl" | "lsr" | "asr" | "ror";
    const dst = makePlace(insn.dstReg, w);
    const rhs: Arm64Expr | null =
      insn.srcReg2 !== null
        ? regExpr(insn.srcReg2, w)
        : insn.immediate !== null
          ? { kind: "const", width: w, value: u64FromLoHi(insn.immediate & 63, 0) }
          : null;
    if (rhs !== null) {
      return makeExact(insn, [
        {
          kind: "writeReg",
          place: dst,
          value: { kind: "binop", op: shOp, width: w, a: regExpr(insn.srcReg, w), b: rhs },
        },
      ]);
    }
    return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
  }

  // `bitfield`: `ubfm`, `sbfm`, `bfm`, `ubfx`, `sbfx`, `bfi`, `bfxil`, `bfc`, `extr`
  if (insn.opClass === "bitfield" && insn.dstReg !== null && (insn.srcReg !== null || insn.opName === "bfc")) {
    const dst = makePlace(insn.dstReg, w);
    if (insn.opName === "extr" && insn.srcReg !== null) {
      const lsb = wBits(word, 15, 10);
      const hiExpr = regExpr(insn.srcReg, w);
      const loExpr = regExpr(insn.srcReg2 ?? insn.srcReg, w);
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: { kind: "extr", width: w, lsb, hi: hiExpr, lo: loExpr } },
      ]);
    }
    const opc = wBits(word, 30, 29);
    const immr = wBits(word, 21, 16);
    const imms = wBits(word, 15, 10);
    const bfOp: "sbfm" | "bfm" | "ubfm" = opc === 0 ? "sbfm" : opc === 1 ? "bfm" : "ubfm";
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: dst,
        value: {
          kind: "bitfield",
          op: bfOp,
          width: w,
          immr,
          imms,
          src: insn.srcReg !== null ? regExpr(insn.srcReg, w) : { kind: "const", width: w, value: u64FromLoHi(0, 0) },
          dst: bfOp === "bfm" ? regExpr(insn.dstReg, w) : { kind: "const", width: w, value: u64FromLoHi(0, 0) },
        },
      },
    ]);
  }

  // `imul` / `mul` / `div` / `idiv`: `mul`, `mneg`, `madd`, `msub`, `smull`, `umull`, `smaddl`, `umaddl`, `smsubl`, `umsubl`, `smulh`, `umulh`, `udiv`, `sdiv`
  if (
    (insn.opClass === "imul" || insn.opClass === "mul" || insn.opClass === "div" || insn.opClass === "idiv") &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    insn.srcReg2 !== null
  ) {
    const dst = makePlace(insn.dstReg, w);
    if (insn.opName === "mul" || insn.opName === "udiv" || insn.opName === "sdiv" || insn.opName === "umulh" || insn.opName === "smulh") {
      return makeExact(insn, [
        {
          kind: "writeReg",
          place: dst,
          value: { kind: "binop", op: insn.opName, width: w, a: regExpr(insn.srcReg, w), b: regExpr(insn.srcReg2, w) },
        },
      ]);
    }
    if (insn.opName === "mneg" || insn.opName === "madd" || insn.opName === "msub") {
      const negate = insn.opName === "mneg" || insn.opName === "msub";
      const acc: Arm64Expr =
        insn.opName === "mneg"
          ? { kind: "const", width: w, value: u64FromLoHi(0, 0) }
          : regExpr(insn.srcReg3 ?? "xzr", w);
      return makeExact(insn, [
        {
          kind: "writeReg",
          place: dst,
          value: { kind: "madd", width: w, negate, mul1: regExpr(insn.srcReg, w), mul2: regExpr(insn.srcReg2, w), acc },
        },
      ]);
    }
    if (
      insn.opName === "smull" ||
      insn.opName === "umull" ||
      insn.opName === "smaddl" ||
      insn.opName === "umaddl" ||
      insn.opName === "smsubl" ||
      insn.opName === "umsubl"
    ) {
      const signed = insn.opName.startsWith("s");
      const negate = insn.opName.includes("sub");
      const hasAcc = insn.opName.includes("add") || insn.opName.includes("sub");
      const acc: Arm64Expr = hasAcc ? regExpr(insn.srcReg3 ?? "xzr", 64) : { kind: "const", width: 64, value: u64FromLoHi(0, 0) };
      return makeExact(insn, [
        {
          kind: "writeReg",
          place: dst,
          value: { kind: "mulLong", signed, negate, mul1: regExpr(insn.srcReg, 32), mul2: regExpr(insn.srcReg2, 32), acc },
        },
      ]);
    }
    return liftHavoc(insn, `unmodeled:imul/${insn.opName}`);
  }

  // `cmovcc`: `csel`, `csinc`, `csinv`, `csneg`, `cset`, `csetm`, `cinc`, `cinv`, `cneg`
  if (insn.opClass === "cmovcc" && insn.dstReg !== null && insn.condition !== null) {
    const dst = makePlace(insn.dstReg, w);
    const op = wBit(word, 30);
    const o2 = wBit(word, 10);
    const rn = wBits(word, 9, 5);
    const rm = wBits(word, 20, 16);
    const condIdx = wBits(word, 15, 12);
    const rawCond = ARM64_CONDITIONS[condIdx] as string;
    const cselOp: "csel" | "csinc" | "csinv" | "csneg" =
      op === 0 ? (o2 === 0 ? "csel" : "csinc") : (o2 === 0 ? "csinv" : "csneg");
    const rnName = arm64GprName(rn, w === 64, false);
    const rmName = arm64GprName(rm, w === 64, false);
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: dst,
        value: {
          kind: "csel",
          op: cselOp,
          width: w,
          cc: rawCond,
          ifTrue: regExpr(rnName, w),
          ifFalse: regExpr(rmName, w),
        },
      },
    ]);
  }

  return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
}

export function liftArm64Insns(insns: readonly DecodedInsn[]): LiftedArm64Insn[] {
  const out: LiftedArm64Insn[] = [];
  for (let i = 0; i < insns.length; i++) {
    out.push(liftArm64Insn(insns[i] as DecodedInsn));
  }
  return out;
}

function addRegUnique(list: string[], raw: string): void {
  const c = arm64NormalizeReg(raw);
  if (c === "xzr") return;
  if (list.indexOf(c) < 0) list.push(c);
}

function collectAddrReads(addr: Arm64Addr, reads: string[]): void {
  if (!addr.pcRelative) addRegUnique(reads, addr.base);
  if (addr.index !== null) addRegUnique(reads, addr.index);
}

function collectVecExprSemantics(expr: Arm64VecExpr, reads: string[], mems: MemAccess[]): void {
  switch (expr.kind) {
    case "readVec":
      addRegUnique(reads, `v${String(expr.reg)}`);
      return;
    case "vecLit128":
      return;
    case "vecLoad":
      collectAddrReads(expr.addr, reads);
      mems.push(addrToMemAccess(expr.addr, expr.bytes, "read"));
      return;
    case "vecLd1r":
      collectAddrReads(expr.addr, reads);
      mems.push(addrToMemAccess(expr.addr, expr.elemBytes, "read"));
      return;
    case "vecFromGpr":
      collectExprSemantics(expr.val, reads, mems);
      return;
    case "vecSetHi64":
      collectVecExprSemantics(expr.dst, reads, mems);
      collectExprSemantics(expr.hi64, reads, mems);
      return;
    case "vecBitwise":
    case "vecArith":
      collectVecExprSemantics(expr.a, reads, mems);
      if (expr.b !== undefined) collectVecExprSemantics(expr.b, reads, mems);
      if (expr.c !== undefined) collectVecExprSemantics(expr.c, reads, mems);
      return;
    case "vecScalarAddp":
    case "vecAcross":
    case "vecRev":
      collectVecExprSemantics(expr.a, reads, mems);
      return;
    case "vecCmp":
      collectVecExprSemantics(expr.a, reads, mems);
      if (expr.b !== undefined) collectVecExprSemantics(expr.b, reads, mems);
      return;
    case "vecDupGpr":
      collectExprSemantics(expr.src, reads, mems);
      return;
    case "vecDupElem":
      collectVecExprSemantics(expr.src, reads, mems);
      return;
    case "vecInsGpr":
      collectVecExprSemantics(expr.dst, reads, mems);
      collectExprSemantics(expr.src, reads, mems);
      return;
    case "vecInsElem":
      collectVecExprSemantics(expr.dst, reads, mems);
      collectVecExprSemantics(expr.src, reads, mems);
      return;
    case "vecPerm":
    case "vecExt":
      collectVecExprSemantics(expr.a, reads, mems);
      collectVecExprSemantics(expr.b, reads, mems);
      return;
    case "vecTbl":
      for (let i = 0; i < expr.len; i++) addRegUnique(reads, `v${String((expr.baseReg + i) & 31)}`);
      collectVecExprSemantics(expr.idx, reads, mems);
      if (expr.fallback !== undefined) collectVecExprSemantics(expr.fallback, reads, mems);
      return;
    case "vecShiftImm":
    case "vecNarrow":
    case "vecPairwiseLong":
      collectVecExprSemantics(expr.a, reads, mems);
      if (expr.dst !== undefined) collectVecExprSemantics(expr.dst, reads, mems);
      return;
    case "vecWidenShift":
      collectVecExprSemantics(expr.a, reads, mems);
      return;
    case "vecWidenAdd":
      collectVecExprSemantics(expr.a, reads, mems);
      collectVecExprSemantics(expr.b, reads, mems);
      return;
    case "vecWidenMul":
      if (expr.acc !== undefined) collectVecExprSemantics(expr.acc, reads, mems);
      collectVecExprSemantics(expr.a, reads, mems);
      collectVecExprSemantics(expr.b, reads, mems);
      return;
    case "vecDot":
      collectVecExprSemantics(expr.acc, reads, mems);
      collectVecExprSemantics(expr.a, reads, mems);
      collectVecExprSemantics(expr.b, reads, mems);
      return;
  }
}

function collectExprSemantics(expr: Arm64Expr, reads: string[], mems: MemAccess[]): void {
  switch (expr.kind) {
    case "const":
    case "tmp":
    case "pcAddr":
      return;
    case "reg":
      addRegUnique(reads, expr.place.reg);
      return;
    case "load":
      collectAddrReads(expr.addr, reads);
      mems.push(addrToMemAccess(expr.addr, expr.width, "read"));
      return;
    case "vecExtractGpr":
      collectVecExprSemantics(expr.src, reads, mems);
      return;
    case "unop":
    case "shiftMod":
    case "extMod":
    case "zext":
    case "sext":
      collectExprSemantics(expr.x, reads, mems);
      return;
    case "binop":
      collectExprSemantics(expr.a, reads, mems);
      collectExprSemantics(expr.b, reads, mems);
      return;
    case "madd":
    case "mulLong":
      collectExprSemantics(expr.mul1, reads, mems);
      collectExprSemantics(expr.mul2, reads, mems);
      collectExprSemantics(expr.acc, reads, mems);
      return;
    case "bitfield":
      collectExprSemantics(expr.src, reads, mems);
      collectExprSemantics(expr.dst, reads, mems);
      return;
    case "extr":
      collectExprSemantics(expr.hi, reads, mems);
      collectExprSemantics(expr.lo, reads, mems);
      return;
    case "movk":
      collectExprSemantics(expr.old, reads, mems);
      return;
    case "csel":
      collectExprSemantics(expr.ifTrue, reads, mems);
      collectExprSemantics(expr.ifFalse, reads, mems);
      return;
  }
}

function flagEffectOfArm64Spec(spec: Arm64FlagSpec): FlagEffect {
  switch (spec.kind) {
    case "none": return "none";
    case "add":
    case "sub":
    case "adc":
    case "sbc":
    case "logic":
      return spec.summary;
    case "ccmp":
      return "clobber";
  }
}

function mergeFlagEffect(a: FlagEffect, b: FlagEffect): FlagEffect {
  if (a === "none") return b;
  if (b === "none") return a;
  if (a === b) return a;
  return "clobber";
}

function invertArm64Cond(cc: string): string {
  const idx = ARM64_CONDITIONS.indexOf(cc);
  if (idx < 0) return cc;
  return ARM64_CONDITIONS[idx ^ 1] as string;
}

/**
 * Derives `DecodedInsn`'s semantic summary fields purely from the lifted ARM64 IR statements.
 */
export function deriveArm64DecodedSemantics(lifted: LiftedArm64Insn): DerivedDecodedSemantics {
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

  const tmps = new Map<number, Arm64Expr>();
  const resolveExpr = (e: Arm64Expr): Arm64Expr =>
    e.kind === "tmp" ? (tmps.get(e.id) ?? e) : e;
  const hasFlagWrite = lifted.stmts.some((s) => s.kind === "setFlags");

  for (let i = 0; i < lifted.stmts.length; i++) {
    const stmt = lifted.stmts[i] as Arm64Stmt;
    switch (stmt.kind) {
      case "let":
        tmps.set(stmt.id, stmt.expr);
        collectExprSemantics(stmt.expr, readsRegs, memAccess);
        break;
      case "writeReg": {
        collectExprSemantics(stmt.value, readsRegs, memAccess);
        if (stmt.value.kind === "csel") {
          // `cset`/`csetm`/`cinc`/`cinv`/`cneg` aliases invert the encoded raw condition!
          const isInvertedAlias =
            lifted.opName === "cset" ||
            lifted.opName === "csetm" ||
            lifted.opName === "cinc" ||
            lifted.opName === "cinv" ||
            lifted.opName === "cneg";
          condition = isInvertedAlias ? invertArm64Cond(stmt.value.cc) : stmt.value.cc;
        }
        if (stmt.place.reg === "sp" && stmt.place.width === 64 && !hasFlagWrite) {
          const val = resolveExpr(stmt.value);
          if (val.kind === "binop" && (val.op === "add" || val.op === "sub")) {
            const lhs = resolveExpr(val.a);
            const rhs = resolveExpr(val.b);
            if (lhs.kind === "reg" && lhs.place.reg === "sp" && rhs.kind === "const") {
              const signedImm =
                rhs.value.hi === 0xffffffff
                  ? (rhs.value.lo | 0)
                  : rhs.value.hi === 0
                    ? (rhs.value.lo >>> 0)
                    : 0;
              stackDelta += val.op === "add" ? signedImm : -signedImm;
            }
          }
        }
        addRegUnique(writesRegs, stmt.place.reg);
        break;
      }
      case "store":
        collectAddrReads(stmt.addr, readsRegs);
        collectExprSemantics(stmt.value, readsRegs, memAccess);
        memAccess.push(addrToMemAccess(stmt.addr, stmt.width, "write"));
        break;
      case "writeVec":
        collectVecExprSemantics(stmt.value, readsRegs, memAccess);
        addRegUnique(writesRegs, `v${String(stmt.reg)}`);
        break;
      case "storeVec":
        collectAddrReads(stmt.addr, readsRegs);
        collectVecExprSemantics(stmt.value, readsRegs, memAccess);
        memAccess.push(addrToMemAccess(stmt.addr, stmt.bytes, "write"));
        break;
      case "loadVecMulti":
        collectAddrReads(stmt.addr, readsRegs);
        memAccess.push(addrToMemAccess(stmt.addr, stmt.nregs * stmt.bytesPerReg, "read"));
        for (let k = 0; k < stmt.nregs; k++) addRegUnique(writesRegs, `v${String((stmt.baseReg + k) & 31)}`);
        break;
      case "storeVecMulti":
        collectAddrReads(stmt.addr, readsRegs);
        memAccess.push(addrToMemAccess(stmt.addr, stmt.nregs * stmt.bytesPerReg, "write"));
        for (let k = 0; k < stmt.nregs; k++) addRegUnique(readsRegs, `v${String((stmt.baseReg + k) & 31)}`);
        break;
      case "setFlags":
        if (stmt.spec.kind === "add" || stmt.spec.kind === "sub" || stmt.spec.kind === "adc" || stmt.spec.kind === "sbc") {
          collectExprSemantics(stmt.spec.lhs, readsRegs, memAccess);
          collectExprSemantics(stmt.spec.rhs, readsRegs, memAccess);
        } else if (stmt.spec.kind === "logic") {
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess);
        } else if (stmt.spec.kind === "ccmp") {
          collectExprSemantics(stmt.spec.lhs, readsRegs, memAccess);
          collectExprSemantics(stmt.spec.rhs, readsRegs, memAccess);
          condition = stmt.spec.cc;
        }
        flagEffect = mergeFlagEffect(flagEffect, flagEffectOfArm64Spec(stmt.spec));
        break;
      case "branch":
        branchKind = "jmp";
        branchTarget = stmt.target;
        terminates = true;
        break;
      case "branchIndirect":
        addRegUnique(readsRegs, stmt.reg.reg);
        branchKind = "jmp";
        terminates = true;
        break;
      case "branchCond":
        branchKind = "jcc";
        branchTarget = stmt.target;
        condition = stmt.cc;
        conditional = true;
        break;
      case "branchZero":
      case "branchBit":
        addRegUnique(readsRegs, stmt.reg.reg);
        branchKind = "jcc";
        branchTarget = stmt.target;
        condition = stmt.nonZero ? "ne" : "eq";
        conditional = true;
        break;
      case "call":
        branchKind = "call";
        branchTarget = stmt.target;
        addRegUnique(writesRegs, "x30");
        break;
      case "ret":
        addRegUnique(readsRegs, stmt.reg.reg);
        branchKind = "ret";
        terminates = true;
        break;
      case "nop":
        break;
      case "touch":
        for (let k = 0; k < stmt.reads.length; k++) addRegUnique(readsRegs, stmt.reads[k] as string);
        for (let k = 0; k < stmt.memReads.length; k++) memAccess.push(stmt.memReads[k] as MemAccess);
        break;
      case "havocReg":
        addRegUnique(writesRegs, stmt.place.reg);
        if (stmt.stackDelta !== undefined) stackDelta += stmt.stackDelta;
        if (stmt.condition !== undefined && condition === null) condition = stmt.condition;
        break;
      case "havocMem":
        memAccess.push(stmt.access);
        break;
      case "havocFlags":
        flagEffect = mergeFlagEffect(flagEffect, stmt.effect);
        break;
      case "sideEffect":
        if (lifted.opClass === "ret") {
          branchKind = "ret";
          terminates = true;
        }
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
    const c = arm64NormalizeReg(regs[i] as string);
    if (c !== "xzr" && out.indexOf(c) < 0) out.push(c);
  }
  out.sort();
  return out;
}

function sameStrList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function memEq(a: MemAccess, b: MemAccess): boolean {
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

/** Asserts exact semantic-field equality between `deriveArm64DecodedSemantics(lifted)` and `insn`. */
export function assertArm64LifterMatchesDecoder(
  insn: DecodedInsn,
  lifted: LiftedArm64Insn,
): { ok: true } | { ok: false; mismatches: string[] } {
  const derived = deriveArm64DecodedSemantics(lifted);
  const mismatches: string[] = [];

  const dr = canonicalSet(insn.readsRegs);
  const ir = canonicalSet(derived.readsRegs);
  if (!sameStrList(dr, ir)) mismatches.push(`readsRegs: decoder=[${dr.join(",")}] vs ir=[${ir.join(",")}]`);

  const dw = canonicalSet(insn.writesRegs);
  const iw = canonicalSet(derived.writesRegs);
  if (!sameStrList(dw, iw)) mismatches.push(`writesRegs: decoder=[${dw.join(",")}] vs ir=[${iw.join(",")}]`);

  if (insn.memAccess.length !== derived.memAccess.length) {
    mismatches.push(`memAccess.length: decoder=${String(insn.memAccess.length)} vs ir=${String(derived.memAccess.length)}`);
  } else {
    for (let i = 0; i < insn.memAccess.length; i++) {
      if (!memEq(insn.memAccess[i] as MemAccess, derived.memAccess[i] as MemAccess)) {
        mismatches.push(`memAccess[${String(i)}]: decoder=${JSON.stringify(insn.memAccess[i])} vs ir=${JSON.stringify(derived.memAccess[i])}`);
      }
    }
  }
  if (insn.flagEffect !== derived.flagEffect) mismatches.push(`flagEffect: decoder=${insn.flagEffect} vs ir=${derived.flagEffect}`);
  if (insn.stackDelta !== derived.stackDelta) mismatches.push(`stackDelta: decoder=${String(insn.stackDelta)} vs ir=${String(derived.stackDelta)}`);
  if (insn.terminates !== derived.terminates) mismatches.push(`terminates: decoder=${String(insn.terminates)} vs ir=${String(derived.terminates)}`);
  if (insn.conditional !== derived.conditional) mismatches.push(`conditional: decoder=${String(insn.conditional)} vs ir=${String(derived.conditional)}`);
  if (insn.branchKind !== derived.branchKind) mismatches.push(`branchKind: decoder=${String(insn.branchKind)} vs ir=${String(derived.branchKind)}`);
  if (insn.branchTarget !== derived.branchTarget) mismatches.push(`branchTarget: decoder=${String(insn.branchTarget)} vs ir=${String(derived.branchTarget)}`);
  if (insn.condition !== derived.condition) mismatches.push(`condition: decoder=${String(insn.condition)} vs ir=${String(derived.condition)}`);
  if (insn.opWidth !== derived.opWidth) mismatches.push(`opWidth: decoder=${String(insn.opWidth)} vs ir=${String(derived.opWidth)}`);
  if (insn.srcWidth !== derived.srcWidth) mismatches.push(`srcWidth: decoder=${String(insn.srcWidth)} vs ir=${String(derived.srcWidth)}`);

  return mismatches.length === 0 ? { ok: true } : { ok: false, mismatches };
}

/** Lifts an AArch64 instruction stream and fails closed on any decoder disagreement. */
export function liftAndCheckArm64(
  insns: readonly DecodedInsn[],
):
  | { ok: true; lifted: LiftedArm64Insn[] }
  | { ok: false; offset: number; opName: string; mismatches: string[] } {
  const lifted: LiftedArm64Insn[] = [];
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const item = liftArm64Insn(insn);
    const checked = assertArm64LifterMatchesDecoder(insn, item);
    if (!checked.ok) {
      return { ok: false, offset: insn.offset, opName: insn.opName, mismatches: checked.mismatches };
    }
    lifted.push(item);
  }
  return { ok: true, lifted };
}

/** Exhaustive per-form coverage list for every modeled `exact`-tier ARM64 instruction form. */
export const EXACT_ARM64_FORM_IDS: readonly string[] = [
  "nop",
  "hint/yield",
  "bti",
  "adr/adr",
  "adr/adrp",
  "mov/reg32",
  "mov/reg64",
  "mov/movz32",
  "mov/movz64",
  "mov/movn32",
  "mov/movn64",
  "mov/movk32",
  "mov/movk64",
  "mov/logimm32",
  "mov/logimm64",
  "movzx/uxtb",
  "movzx/uxth",
  "movsx/sxtb",
  "movsx/sxth",
  "movsx/sxtw",
  "unary/neg32",
  "unary/neg64",
  "unary/negs32",
  "unary/negs64",
  "unary/mvn32",
  "unary/mvn64",
  "unary/clz32",
  "unary/clz64",
  "unary/cls32",
  "unary/cls64",
  "unary/rbit32",
  "unary/rbit64",
  "unary/rev32_w",
  "unary/rev64",
  "unary/rev32_x",
  "unary/rev16",
  "alu/add32_reg",
  "alu/add64_reg",
  "alu/add32_imm",
  "alu/add64_imm",
  "alu/adds32_reg",
  "alu/adds64_reg",
  "alu/adds64_imm",
  "alu/sub32_reg",
  "alu/sub64_reg",
  "alu/sub32_imm",
  "alu/sub64_imm",
  "alu/subs32_reg",
  "alu/subs64_reg",
  "alu/subs64_imm",
  "alu/and32_reg",
  "alu/and64_reg",
  "alu/and64_imm",
  "alu/ands32_reg",
  "alu/ands64_reg",
  "alu/bic32_reg",
  "alu/bic64_reg",
  "alu/bics64_reg",
  "alu/orr32_reg",
  "alu/orr64_reg",
  "alu/orr64_imm",
  "alu/orn64_reg",
  "alu/eor32_reg",
  "alu/eor64_reg",
  "alu/eor64_imm",
  "alu/eon64_reg",
  "alu_carry/adc64",
  "alu_carry/adcs64",
  "alu_carry/sbc64",
  "alu_carry/sbcs64",
  "cmp/cmp32_reg",
  "cmp/cmp64_reg",
  "cmp/cmp64_imm",
  "cmp/cmn64_reg",
  "cmp/ccmp64_reg",
  "cmp/ccmp64_imm",
  "test/tst32_reg",
  "test/tst64_reg",
  "test/tst64_imm",
  "shift/lsl32_reg",
  "shift/lsl64_reg",
  "shift/lsl64_imm",
  "shift/lsr32_reg",
  "shift/lsr64_reg",
  "shift/lsr64_imm",
  "shift/asr32_reg",
  "shift/asr64_reg",
  "shift/asr64_imm",
  "rotate/ror32_reg",
  "rotate/ror64_reg",
  "rotate/ror64_imm",
  "bitfield/ubfx64",
  "bitfield/sbfx64",
  "bitfield/bfi64",
  "bitfield/extr64",
  "imul/mul32",
  "imul/mul64",
  "imul/madd64",
  "imul/msub64",
  "imul/smull",
  "imul/umull",
  "imul/umulh",
  "imul/smulh",
  "imul/udiv32",
  "imul/udiv64",
  "imul/sdiv32",
  "imul/sdiv64",
  "cmovcc/csel32",
  "cmovcc/csel64",
  "cmovcc/csinc64",
  "cmovcc/csinv64",
  "cmovcc/csneg64",
  "cmovcc/cset64",
  "cmovcc/csetm64",
  "mem/ldr32",
  "mem/ldr64",
  "mem/ldrb",
  "mem/ldrh",
  "mem/ldrsb",
  "mem/ldrsh",
  "mem/ldrsw",
  "mem/str32",
  "mem/str64",
  "mem/strb",
  "mem/strh",
  "mem/ldr_wb",
  "mem/str_wb",
  "mem/ldr_reg_idx",
  "mem/ldp64",
  "mem/stp64",
  "mem/ldr_lit64",
  "jmp/b",
  "call/bl",
  "jcc/b_cc",
  "jcc/cbz",
  "jcc/cbnz",
  "jcc/tbz",
  "jcc/tbnz",
  "ret/ret",
  // NEON integer exact-tier forms (`zerolang-neon-arm64-v1`)
  "neon/ldr_vec",
  "neon/str_vec",
  "neon/ldp_vec",
  "neon/stp_vec",
  "neon/ld1",
  "neon/st1",
  "neon/ld1r",
  "neon/fmov",
  "neon/movi",
  "neon/mvni",
  "neon/dup",
  "neon/ins",
  "neon/umov",
  "neon/smov",
  "neon/and",
  "neon/bic",
  "neon/orr",
  "neon/orn",
  "neon/eor",
  "neon/mvn",
  "neon/bsl",
  "neon/bit",
  "neon/bif",
  "neon/add",
  "neon/sub",
  "neon/addp",
  "neon/saddlp",
  "neon/uaddlp",
  "neon/sadalp",
  "neon/uadalp",
  "neon/saddl",
  "neon/saddl2",
  "neon/uaddl",
  "neon/uaddl2",
  "neon/saddw",
  "neon/saddw2",
  "neon/uaddw",
  "neon/uaddw2",
  "neon/smull",
  "neon/smull2",
  "neon/umull",
  "neon/umull2",
  "neon/smlal",
  "neon/smlal2",
  "neon/umlal",
  "neon/umlal2",
  "neon/smlsl",
  "neon/smlsl2",
  "neon/umlsl",
  "neon/umlsl2",
  "neon/sdot",
  "neon/udot",
  "neon/mul",
  "neon/mla",
  "neon/mls",
  "neon/neg",
  "neon/abs",
  "neon/cnt",
  "neon/sqadd",
  "neon/uqadd",
  "neon/sqsub",
  "neon/uqsub",
  "neon/smax",
  "neon/umax",
  "neon/smin",
  "neon/umin",
  "neon/sabd",
  "neon/uabd",
  "neon/addv",
  "neon/saddlv",
  "neon/uaddlv",
  "neon/smaxv",
  "neon/umaxv",
  "neon/sminv",
  "neon/uminv",
  "neon/cmeq",
  "neon/cmgt",
  "neon/cmge",
  "neon/cmhi",
  "neon/cmhs",
  "neon/cmlt",
  "neon/cmle",
  "neon/cmtst",
  "neon/ext",
  "neon/tbl",
  "neon/tbx",
  "neon/zip1",
  "neon/zip2",
  "neon/uzp1",
  "neon/uzp2",
  "neon/trn1",
  "neon/trn2",
  "neon/rev16",
  "neon/rev32",
  "neon/rev64",
  "neon/shrn",
  "neon/shrn2",
  "neon/xtn",
  "neon/xtn2",
  "neon/shl",
  "neon/sshr",
  "neon/ushr",
  "neon/sli",
  "neon/sri",
  "neon/ssra",
  "neon/usra",
  "neon/sshll",
  "neon/sshll2",
  "neon/ushll",
  "neon/ushll2",
  "neon/sxtl",
  "neon/sxtl2",
  "neon/uxtl",
  "neon/uxtl2",
  "neon/shll",
  "neon/shll2",
];

/** Classifies an `exact`-tier ARM64 instruction into its canonical form ID in `EXACT_ARM64_FORM_IDS`. */
export function classifyExactArm64FormId(insn: DecodedInsn, lifted: LiftedArm64Insn): string | null {
  if (lifted.tier !== "exact") return null;
  if (insn.opClass.startsWith("neon_")) {
    if (insn.opName === "ld1") return "neon/ld1";
    if (insn.opName === "st1") return "neon/st1";
    if (insn.opName === "ld1r") return "neon/ld1r";
    if (insn.opName === "ldp" || insn.opName === "ldnp") return "neon/ldp_vec";
    if (insn.opName === "stp" || insn.opName === "stnp") return "neon/stp_vec";
    if (insn.opName === "ldr" || insn.opName === "ldur") return "neon/ldr_vec";
    if (insn.opName === "str" || insn.opName === "stur") return "neon/str_vec";
    if (insn.opName === "mov" && insn.memAccess.length === 0) {
      const s0 = lifted.stmts[0];
      if (s0 !== undefined && s0.kind === "writeVec" && (s0.value.kind === "vecInsGpr" || s0.value.kind === "vecInsElem")) {
        return "neon/ins";
      }
      return "neon/orr";
    }
    return `neon/${insn.opName}`;
  }
  const w = insn.opWidth === 32 ? "32" : "64";

  if (insn.opClass === "nop" || insn.opClass === "prefetch") return "nop";
  if (insn.opClass === "hint") return "hint/yield";
  if (insn.opClass === "bti") return "bti";
  if (insn.opClass === "adr") return `adr/${insn.opName}`;
  if (insn.opClass === "ret") return "ret/ret";
  if (insn.opClass === "jmp") return "jmp/b";
  if (insn.opClass === "call") return "call/bl";
  if (insn.opClass === "jcc") {
    if (insn.opName.startsWith("b.")) return "jcc/b_cc";
    return `jcc/${insn.opName}`;
  }
  if (insn.opClass === "ldr_lit") return "mem/ldr_lit64";
  if (insn.memAccess.length === 2) {
    return insn.opName === "stp" || insn.opName === "stnp" ? "mem/stp64" : "mem/ldp64";
  }
  if (insn.memAccess.length === 1) {
    const m = insn.memAccess[0] as MemAccess;
    if (insn.writeback === "pre" || insn.writeback === "post") {
      return m.kind === "read" ? "mem/ldr_wb" : "mem/str_wb";
    }
    if (m.index !== null) return "mem/ldr_reg_idx";
    if (insn.opName === "ldr" || insn.opName === "ldur") return `mem/ldr${w}`;
    if (insn.opName === "str" || insn.opName === "stur") return `mem/str${w}`;
    return `mem/${insn.opName}`;
  }
  if (insn.opClass === "mov") {
    if (insn.opName === "movz" || insn.opName === "movn" || insn.opName === "movk") return `mov/${insn.opName}${w}`;
    if (insn.srcReg !== null) return `mov/reg${w}`;
    return `mov/logimm${w}`;
  }
  if (insn.opClass === "movzx" || insn.opClass === "movsx") return `${insn.opClass}/${insn.opName}`;
  if (insn.opClass === "unary" || insn.opClass === "bitscan" || insn.opClass === "bswap" || insn.opClass === "bitops") {
    if (insn.opName === "rev") return w === "32" ? "unary/rev32_w" : "unary/rev64";
    if (insn.opName === "rev32") return "unary/rev32_x";
    if (insn.opName === "rev16") return "unary/rev16";
    return `unary/${insn.opName}${w}`;
  }
  if (insn.opClass === "alu") {
    const suf = insn.srcReg2 !== null ? "reg" : "imm";
    return `alu/${insn.opName}${w}_${suf}`;
  }
  if (insn.opClass === "alu_carry") return `alu_carry/${insn.opName}${w}`;
  if (insn.opClass === "cmp") {
    const suf = insn.srcReg2 !== null ? "reg" : "imm";
    return `cmp/${insn.opName}${w}_${suf}`;
  }
  if (insn.opClass === "test") {
    const suf = insn.srcReg2 !== null ? "reg" : "imm";
    return `test/tst${w}_${suf}`;
  }
  if (insn.opClass === "shift" || insn.opClass === "rotate") {
    const suf = insn.srcReg2 !== null ? "reg" : "imm";
    return `${insn.opClass}/${insn.opName}${w}_${suf}`;
  }
  if (insn.opClass === "bitfield") {
    if (insn.opName === "extr") return "bitfield/extr64";
    if (insn.opName === "ubfx" || insn.opName === "ubfm") return "bitfield/ubfx64";
    if (insn.opName === "sbfx" || insn.opName === "sbfm") return "bitfield/sbfx64";
    return "bitfield/bfi64";
  }
  if (insn.opClass === "imul" || insn.opClass === "mul" || insn.opClass === "div" || insn.opClass === "idiv") {
    if (insn.opName === "mul" || insn.opName === "udiv" || insn.opName === "sdiv") return `imul/${insn.opName}${w}`;
    if (insn.opName === "madd" || insn.opName === "msub") return `imul/${insn.opName}${w}`;
    return `imul/${insn.opName}`;
  }
  if (insn.opClass === "cmovcc") {
    if (insn.opName === "csel") return `cmovcc/csel${w}`;
    return `cmovcc/${insn.opName}${w}`;
  }
  return null;
}
