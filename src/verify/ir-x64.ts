/**
 * Two-tier x86-64 intermediate representation (Step 2 of the verifier soundness plan).
 *
 * Every decoded x86-64 instruction lifts into one of two explicit tiers:
 *   - `exact`: full bit-accurate micro-operation semantics (registers, sub-register
 *     partial writes and 32-bit zero-extension, memory loads/stores, arithmetic/bitwise/
 *     shift/multiply/sign-extend/zero-extend, flags, condition codes, stack, control flow,
 *     and scalar bit-scan plus SSE2/AVX2 integer vector lanes).
 *   - `havoc`: explicit over-approximation for unmodeled instructions (such as SSE/AVX
 *     float ops, AVX-512/EVEX vector ops, VEX BMI and shuffle forms outside the AVX2
 *     integer set, syscall, cpuid, atomic, and string ops).
 *     Every read, memory access, and written destination (`havocReg`, `havocMem`, `havocFlags`)
 *     remains explicit in the IR statements so nothing is silently dropped.
 *
 * Tier contract:
 *   - Static verifiers accept `havoc` by dropping every havoced destination to top.
 *   - Concrete evaluators, SMT provers, and emulators refuse `havoc` fail-closed.
 *
 * Zero `BigInt` (`scriptc --strict` + Node 24 parity).
 */
import type {
  BranchKind,
  FlagEffect,
  MemAccess,
  OperandWidth,
  RegisterWidth,
  SubRegKind,
} from "../arch/insn.ts";

export const IR_X64_SCHEMA = "zerolang-ir-x64-v1";

export type IrTier = "exact" | "havoc";

export type IrConsumer = "verifier" | "eval" | "prover" | "emulator";

/** Exact 64-bit bitvector represented as two unsigned 32-bit halves (`lo + hi * 2^32`). */
export type U64Word = {
  lo: number;
  hi: number;
};

export function u64Zero(): U64Word {
  return { lo: 0, hi: 0 };
}

export function u64FromSignedInt(n: number): U64Word {
  if (n >= 0) {
    const lo = n >>> 0;
    const hi = Math.floor(n / 4294967296) >>> 0;
    return { lo, hi };
  }
  // Exact two's-complement 64-bit representation for negative JS safe integers.
  const mag = -n;
  const magLo = mag >>> 0;
  const magHi = Math.floor(mag / 4294967296) >>> 0;
  const invLo = (~magLo) >>> 0;
  const invHi = (~magHi) >>> 0;
  const lo = (invLo + 1) >>> 0;
  const carry = lo === 0 ? 1 : 0;
  const hi = (invHi + carry) >>> 0;
  return { lo, hi };
}

export function u64FromLoHi(lo: number, hi: number): U64Word {
  return { lo: lo >>> 0, hi: hi >>> 0 };
}

export function u64MaskWidth(w: U64Word, width: RegisterWidth): U64Word {
  if (width === 8) return { lo: w.lo & 0xff, hi: 0 };
  if (width === 16) return { lo: w.lo & 0xffff, hi: 0 };
  if (width === 32) return { lo: w.lo >>> 0, hi: 0 };
  return { lo: w.lo >>> 0, hi: w.hi >>> 0 };
}

export function u64Equal(a: U64Word, b: U64Word): boolean {
  return (a.lo >>> 0) === (b.lo >>> 0) && (a.hi >>> 0) === (b.hi >>> 0);
}

/** A register storage slice: canonical 64-bit register name plus width and sub-register view. */
export type IrRegPlace = {
  /** Canonical register name (`rax`..`r15`, `xmm0`..`xmm31`, `k0`..`k7`). */
  reg: string;
  width: OperandWidth;
  sub: SubRegKind | null;
};

/** Effective address expression (`base + index * scale + disp`, or `rip + nextOffset + disp`). */
export type IrAddr = {
  base: string | null;
  index: string | null;
  scale: number;
  disp: number;
  ripRelative: boolean;
  nextOffset: number;
};

export type IrUnOp = "neg" | "not" | "bswap";

export type IrBinOp =
  | "add"
  | "sub"
  | "adc"
  | "sbb"
  | "and"
  | "or"
  | "xor"
  | "bts"
  | "btr"
  | "btc"
  | "shl"
  | "shr"
  | "sar"
  | "rol"
  | "ror"
  | "imul";

export type IrVecWidth = 128 | 256 | 512;

export type IrVecLaneBits = 8 | 16 | 32 | 64;

export type IrMaskWidth = 8 | 16 | 32 | 64;

export type IrVecOp =
  | "and"
  | "andn"
  | "or"
  | "xor"
  | "add"
  | "sub"
  | "addus"
  | "subus"
  | "adds"
  | "subs"
  | "minu"
  | "maxu"
  | "mins"
  | "maxs"
  | "mullw"
  | "mull"
  | "muludq"
  | "sadbw"
  | "cmpeq"
  | "cmpgt"
  | "pshufb"
  | "shl_var"
  | "shl_imm"
  | "shr_imm"
  | "sar_imm"
  | "shl_low64"
  | "shr_low64"
  | "sar_low64"
  | "shl_bytes"
  | "shr_bytes"
  | "sllv"
  | "srlv"
  | "srav"
  | "pshufb"
  | "pshufd"
  | "pshuflw"
  | "pshufhw"
  | "punpckl"
  | "punpckh"
  | "packss"
  | "packus"
  | "packusdw"
  | "permq"
  | "permd";

export type IrVecExpr =
  | { kind: "vecReg"; reg: string; width: IrVecWidth }
  | {
      kind: "vecLoad";
      addr: IrAddr;
      bytes: 1 | 4 | 8 | 16 | 32 | 64;
      maskReg?: number;
      zeroing?: boolean;
      elemBits?: 8 | 16 | 32 | 64;
      /** For masked EVEX memory broadcasts: suppress memory faults only when all `broadcastMaskBits` low mask bits are 0. */
      broadcastMaskBits?: number;
    }
  | { kind: "vecFromGpr"; expr: IrExpr; bits: 32 | 64 }
  | { kind: "vecBinOp"; op: IrVecOp; width: IrVecWidth; laneBits: IrVecLaneBits; a: IrVecExpr; b: IrVecExpr }
  | { kind: "vecImmOp"; op: IrVecOp; width: IrVecWidth; laneBits: IrVecLaneBits; a: IrVecExpr; imm: number }
  | { kind: "vecBinImmOp"; op: "palignr" | "perm2i128" | "inserti128"; width: IrVecWidth; a: IrVecExpr; b: IrVecExpr; imm: number }
  /** Replicates lane 0 of `a` (`laneBits` wide) into every lane of `width`; `laneBits: 128` duplicates the low 128 bits. */
  | { kind: "vecBroadcast"; width: IrVecWidth; laneBits: 8 | 16 | 32 | 64 | 128; a: IrVecExpr }
  /** Broadcasts the low `laneBits` of a scalar GPR expression into every lane of `width` (EVEX `vpbroadcastb/d/q` from GPR). */
  | { kind: "vecBroadcastGpr"; width: IrVecWidth; laneBits: 8 | 32 | 64; val: IrExpr }
  /** Zero-extends packed 16-bit lanes in the low half of `a` to 32-bit lanes (`vpmovzxwd`). */
  | { kind: "vecZxwd"; width: IrVecWidth; a: IrVecExpr }
  /** Unsigned-byte × signed-byte 4-way dot-product accumulate into 32-bit lanes (`vpdpbusd`). */
  | { kind: "vecDpbusd"; width: IrVecWidth; acc: IrVecExpr; a: IrVecExpr; b: IrVecExpr }
  /** Takes the low (`high: false`) or high (`high: true`) 128 bits of a 256-bit vector. */
  | { kind: "vecExtract128"; a: IrVecExpr; high: boolean };

export type IrMaskExpr =
  | { kind: "maskReg"; reg: number }
  | { kind: "maskLoad"; addr: IrAddr; bytes: 1 | 2 | 4 | 8 }
  | { kind: "maskFromGpr"; expr: IrExpr; bits: IrMaskWidth }
  | { kind: "maskBinOp"; op: "or" | "and" | "andn" | "xor" | "xnor"; bits: IrMaskWidth; a: IrMaskExpr; b: IrMaskExpr }
  | { kind: "maskNot"; bits: IrMaskWidth; a: IrMaskExpr }
  | { kind: "maskShift"; dir: "shl" | "shr"; bits: IrMaskWidth; a: IrMaskExpr; imm: number }
  | {
      kind: "maskFromVecCmp";
      op: "eq" | "gt" | "cmpb" | "cmpub" | "testm" | "testnm";
      width: IrVecWidth;
      laneBits: 8 | 32 | 64;
      a: IrVecExpr;
      b: IrVecExpr;
      imm?: number;
      maskReg?: number;
    }
  | { kind: "maskFromVecMsb"; width: IrVecWidth; a: IrVecExpr };

export type IrExpr =
  | { kind: "const"; width: RegisterWidth; value: U64Word }
  | { kind: "reg"; place: IrRegPlace }
  | { kind: "load"; addr: IrAddr; width: number }
  | { kind: "lea"; addr: IrAddr; width: RegisterWidth }
  | { kind: "unop"; op: IrUnOp; width: RegisterWidth; x: IrExpr }
  | { kind: "binop"; op: IrBinOp; width: RegisterWidth; a: IrExpr; b: IrExpr }
  | { kind: "zext"; fromWidth: RegisterWidth; toWidth: RegisterWidth; x: IrExpr }
  | { kind: "sext"; fromWidth: RegisterWidth; toWidth: RegisterWidth; x: IrExpr }
  | { kind: "cond"; cc: string }
  | { kind: "select"; width: RegisterWidth; cc: string; ifTrue: IrExpr; ifFalse: IrExpr }
  | { kind: "vecToGpr"; vec: IrVecExpr; bits: 32 | 64 }
  | { kind: "vecMovemask"; vec: IrVecExpr; width: IrVecWidth }
  | { kind: "maskToGpr"; mask: IrMaskExpr; bits: IrMaskWidth; gprWidth: 32 | 64 }
  | { kind: "bzhi"; width: 32 | 64; src: IrExpr; index: IrExpr }
  | { kind: "popcnt"; width: 16 | 32 | 64; x: IrExpr }
  | { kind: "crc32"; width: 32 | 64; srcWidth: RegisterWidth; acc: IrExpr; src: IrExpr }
  | { kind: "bitscan"; dir: "bsf" | "bsr" | "tzcnt" | "lzcnt"; width: 16 | 32 | 64; x: IrExpr; fallback: IrExpr }
  | { kind: "bmiUnary"; op: "blsr" | "blsi" | "blsmsk"; width: 32 | 64; x: IrExpr }
  | { kind: "tmp"; id: number; width: RegisterWidth };

export type IrFlagSpec =
  | { kind: "none" }
  | { kind: "cmp"; width: RegisterWidth; lhs: IrExpr; rhs: IrExpr }
  | { kind: "test"; width: RegisterWidth; lhs: IrExpr; rhs: IrExpr }
  | { kind: "alu"; op: "add" | "sub" | "and" | "or" | "xor" | "neg"; width: RegisterWidth; lhs: IrExpr; rhs: IrExpr; result: IrExpr }
  | { kind: "incdec"; op: "inc" | "dec"; width: RegisterWidth; before: IrExpr; result: IrExpr }
  | { kind: "shift"; op: "shl" | "shr" | "sar" | "rol" | "ror"; width: RegisterWidth; before: IrExpr; count: IrExpr; result: IrExpr }
  | { kind: "imul"; width: RegisterWidth; lhs: IrExpr; rhs: IrExpr; result: IrExpr }
  | { kind: "bitscan"; op?: "bsf" | "bsr" | "tzcnt" | "lzcnt"; width: 16 | 32 | 64; src: IrExpr }
  | { kind: "bmiUnary"; op: "blsr" | "blsi" | "blsmsk"; width: 32 | 64; src: IrExpr; result: IrExpr }
  | { kind: "andn"; width: 32 | 64; result: IrExpr }
  | { kind: "vptest"; width: IrVecWidth; a: IrVecExpr; b: IrVecExpr }
  | { kind: "kortest"; bits: IrMaskWidth; a: IrMaskExpr; b: IrMaskExpr }
  | { kind: "bzhi"; width: 32 | 64; src: IrExpr; index: IrExpr; result: IrExpr }
  | { kind: "popcnt"; width: 16 | 32 | 64; src: IrExpr }
  | { kind: "carryAlu"; op: "adc" | "sbb"; width: RegisterWidth; lhs: IrExpr; rhs: IrExpr; result: IrExpr }
  | { kind: "bittest"; width: 16 | 32 | 64; src: IrExpr; bit: IrExpr }
  | { kind: "setFlag"; flag: "cf" | "df"; value: boolean };

export type IrStmt =
  | { kind: "let"; id: number; width: RegisterWidth; expr: IrExpr }
  | { kind: "writeReg"; place: IrRegPlace; value: IrExpr }
  | {
      kind: "writeVec";
      reg: string;
      width: IrVecWidth;
      preserveUpper128: boolean;
      value: IrVecExpr;
      maskReg?: number;
      zeroing?: boolean;
      elemBits?: 8 | 16 | 32 | 64;
    }
  | { kind: "writeMask"; reg: number; value: IrMaskExpr }
  | { kind: "vzeroUpper" }
  | { kind: "store"; addr: IrAddr; width: number; value: IrExpr }
  | {
      kind: "storeVec";
      addr: IrAddr;
      bytes: 4 | 8 | 16 | 32 | 64;
      value: IrVecExpr;
      maskReg?: number;
      elemBits?: 8 | 16 | 32 | 64;
    }
  | { kind: "storeMask"; addr: IrAddr; bytes: 1 | 2 | 4 | 8; value: IrMaskExpr }
  | { kind: "setFlags"; spec: IrFlagSpec }
  | { kind: "push"; value: IrExpr; width: 8 }
  | { kind: "pop"; dst: IrRegPlace; width: 8 }
  | { kind: "branch"; branchKind: "jmp"; target: number }
  | { kind: "branchIndirect"; target: IrExpr }
  | { kind: "jcc"; cc: string; target: number; fallthrough: number }
  | { kind: "call"; target: number; returnOffset: number }
  | { kind: "ret" }
  | { kind: "repneScasb" }
  | { kind: "divU64"; divisor: IrExpr }
  | { kind: "mulWide"; signed: boolean; width: RegisterWidth; rhs: IrExpr }
  | { kind: "divWide"; signed: boolean; width: RegisterWidth; divisor: IrExpr }
  | { kind: "nop" }
  | { kind: "touch"; reads: readonly string[]; memReads: readonly MemAccess[] }
  | { kind: "havocReg"; place: IrRegPlace; reason: string }
  | { kind: "havocMem"; access: MemAccess; reason: string }
  | { kind: "havocFlags"; effect: FlagEffect; reason: string }
  | { kind: "sideEffect"; opName: string; reason: string };

export type LiftedInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  opClass: string;
  opName: string;
  tier: IrTier;
  havocReasons: readonly string[];
  stmts: readonly IrStmt[];
  opWidth: OperandWidth;
  srcWidth: OperandWidth;
  dstSubReg: SubRegKind | null;
  srcSubReg: SubRegKind | null;
};

export type DerivedDecodedSemantics = {
  readsRegs: string[];
  writesRegs: string[];
  memAccess: MemAccess[];
  flagEffect: FlagEffect;
  stackDelta: number;
  terminates: boolean;
  conditional: boolean;
  branchKind: BranchKind | null;
  branchTarget: number | null;
  condition: string | null;
  opWidth: OperandWidth;
  srcWidth: OperandWidth;
  dstSubReg: SubRegKind | null;
  srcSubReg: SubRegKind | null;
};

/** True when a lifted instruction carries any explicit `havoc` or external `sideEffect` statement. */
export function hasHavoc(lifted: LiftedInsn): boolean {
  if (lifted.tier === "havoc") return true;
  for (let i = 0; i < lifted.stmts.length; i++) {
    const k = (lifted.stmts[i] as IrStmt).kind;
    if (k === "havocReg" || k === "havocMem" || k === "havocFlags" || k === "sideEffect") {
      return true;
    }
  }
  return false;
}

/** True when a lifted instruction is completely modeled in the `exact` tier. */
export function isExactTier(lifted: LiftedInsn): boolean {
  return !hasHavoc(lifted);
}

/**
 * Enforces the two-tier consumer contract:
 *   - `verifier` accepts both `exact` and `havoc` (sound over-approximation).
 *   - `eval`, `prover`, and `emulator` refuse `havoc` fail-closed.
 */
export function requireTierForConsumer(
  lifted: LiftedInsn,
  consumer: IrConsumer,
): { ok: true } | { ok: false; code: "ir-havoc-refused"; message: string } {
  if (consumer === "verifier" || isExactTier(lifted)) {
    return { ok: true };
  }
  const detail = lifted.havocReasons.length > 0 ? lifted.havocReasons.join("; ") : `${lifted.opClass}/${lifted.opName}`;
  return {
    ok: false,
    code: "ir-havoc-refused",
    message: `${consumer} refuses havoc-tier instruction ${lifted.opName} at offset ${String(lifted.offset)} (${detail})`,
  };
}
