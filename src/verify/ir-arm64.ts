/**
 * Two-tier AArch64 (ARM64) intermediate representation (Step 5 of the verifier soundness plan).
 *
 * Mirrors `src/verify/ir-x64.ts`:
 *   - `exact`: complete bit-accurate scalar integer, logical, carry, shift/rotate, bitfield,
 *     multiply/divide, conditional-select, memory, and control-flow semantics.
 *   - `havoc`: explicit sound over-approximation (`touch`, `havocReg`, `havocMem`,
 *     `havocFlags`, `sideEffect`) for unmodeled instructions (NEON/FP, `svc`, atomics,
 *     barriers, system registers, and PAC).
 *
 * Consumer policy:
 *   - `verifier` accepts both `exact` and `havoc`.
 *   - `eval`, `prover`, and `emulator` refuse `havoc` fail-closed (`ir-havoc-refused`).
 */
import type {
  Arm64ExtendKind,
  Arm64ShiftKind,
  FlagEffect,
  MemAccess,
  OperandWidth,
  SubRegKind,
} from "../arch/insn.ts";
import type { IrConsumer, IrTier, U64Word } from "./ir-x64.ts";

export type { IrConsumer, IrTier, U64Word };

export type Arm64Width = 32 | 64;

export type Arm64RegPlace = {
  /** Canonical register name (`x0`..`x30`, `sp`, `xzr`, or `v0`..`v31`). */
  reg: string;
  width: OperandWidth;
};

export type Arm64Addr = {
  base: string;
  index: string | null;
  scale: 1 | 2 | 4 | 8 | 16;
  disp: number;
  indexExtend: Arm64ExtendKind | null;
  pcRelative: boolean;
  /** Instruction PC offset (used for PC-relative `ldr` literal). */
  pcOffset: number;
};

export type Arm64UnOp = "not" | "neg" | "clz" | "cls" | "rbit" | "rev" | "rev32" | "rev16";

export type Arm64BinOp =
  | "add"
  | "sub"
  | "adc"
  | "sbc"
  | "and"
  | "bic"
  | "orr"
  | "orn"
  | "eor"
  | "eon"
  | "lsl"
  | "lsr"
  | "asr"
  | "ror"
  | "mul"
  | "udiv"
  | "sdiv"
  | "umulh"
  | "smulh";

export type Arm64VecBitwiseOp = "and" | "bic" | "orr" | "orn" | "eor" | "mvn" | "bsl" | "bit" | "bif";

export type Arm64VecArithOp =
  | "add"
  | "sub"
  | "addp"
  | "mul"
  | "mla"
  | "mls"
  | "neg"
  | "abs"
  | "cnt"
  | "sqadd"
  | "uqadd"
  | "sqsub"
  | "uqsub"
  | "smax"
  | "umax"
  | "smin"
  | "umin"
  | "sabd"
  | "uabd";

export type Arm64VecAcrossOp = "addv" | "saddlv" | "uaddlv" | "smaxv" | "umaxv" | "sminv" | "uminv";

export type Arm64VecPairwiseLongOp = "saddlp" | "uaddlp" | "sadalp" | "uadalp";

export type Arm64VecCmpOp = "cmeq" | "cmgt" | "cmge" | "cmhi" | "cmhs" | "cmlt" | "cmle" | "cmtst";

export type Arm64VecPermOp = "uzp1" | "uzp2" | "trn1" | "trn2" | "zip1" | "zip2";

export type Arm64VecShiftImmOp = "shl" | "sshr" | "ushr" | "sli" | "sri" | "ssra" | "usra";

export type Arm64VecWidenMulOp = "smull" | "umull" | "smlal" | "umlal" | "smlsl" | "umlsl";

/** 128-bit AArch64 NEON vector expression (pure value, zero BigInt). */
export type Arm64VecExpr =
  | { kind: "readVec"; reg: number }
  | { kind: "vecLit128"; w0: number; w1: number; w2: number; w3: number }
  | { kind: "vecLoad"; addr: Arm64Addr; bytes: 1 | 2 | 4 | 8 | 16; requiredAlign?: 1 | 16 }
  | { kind: "vecLd1r"; addr: Arm64Addr; elemBytes: 1 | 2 | 4 | 8; q: 0 | 1; requiredAlign?: 1 | 16 }
  | { kind: "vecFromGpr"; val: Arm64Expr; bytes: 4 | 8 }
  | { kind: "vecSetHi64"; dst: Arm64VecExpr; hi64: Arm64Expr }
  | { kind: "vecBitwise"; op: Arm64VecBitwiseOp; a: Arm64VecExpr; b?: Arm64VecExpr; c?: Arm64VecExpr; q: 0 | 1 }
  | { kind: "vecArith"; op: Arm64VecArithOp; a: Arm64VecExpr; b?: Arm64VecExpr; c?: Arm64VecExpr; size: 0 | 1 | 2 | 3; q: 0 | 1 }
  | { kind: "vecScalarAddp"; a: Arm64VecExpr }
  | { kind: "vecPairwiseLong"; op: Arm64VecPairwiseLongOp; a: Arm64VecExpr; dst?: Arm64VecExpr; size: 0 | 1 | 2; q: 0 | 1 }
  | { kind: "vecAcross"; op: Arm64VecAcrossOp; a: Arm64VecExpr; size: 0 | 1 | 2; q: 0 | 1 }
  | { kind: "vecCmp"; op: Arm64VecCmpOp; a: Arm64VecExpr; b?: Arm64VecExpr; size: 0 | 1 | 2 | 3; q: 0 | 1 }
  | { kind: "vecDupGpr"; src: Arm64Expr; size: 0 | 1 | 2 | 3; q: 0 | 1 }
  | { kind: "vecDupElem"; src: Arm64VecExpr; srcIdx: number; size: 0 | 1 | 2 | 3; q: 0 | 1 }
  | { kind: "vecInsGpr"; dst: Arm64VecExpr; src: Arm64Expr; dstIdx: number; size: 0 | 1 | 2 | 3 }
  | { kind: "vecInsElem"; dst: Arm64VecExpr; src: Arm64VecExpr; dstIdx: number; srcIdx: number; size: 0 | 1 | 2 | 3 }
  | { kind: "vecPerm"; op: Arm64VecPermOp; a: Arm64VecExpr; b: Arm64VecExpr; size: 0 | 1 | 2 | 3; q: 0 | 1 }
  | { kind: "vecExt"; a: Arm64VecExpr; b: Arm64VecExpr; imm4: number; q: 0 | 1 }
  | { kind: "vecTbl"; baseReg: number; len: 1 | 2 | 3 | 4; idx: Arm64VecExpr; fallback?: Arm64VecExpr; q: 0 | 1 }
  | { kind: "vecRev"; op: "rev16" | "rev32" | "rev64"; a: Arm64VecExpr; size: 0 | 1 | 2; q: 0 | 1 }
  | { kind: "vecShiftImm"; op: Arm64VecShiftImmOp; a: Arm64VecExpr; dst?: Arm64VecExpr; size: 0 | 1 | 2 | 3; shift: number; q: 0 | 1 }
  | { kind: "vecNarrow"; op: "shrn" | "xtn"; a: Arm64VecExpr; dst?: Arm64VecExpr; dstSize: 0 | 1 | 2; shift: number; q: 0 | 1 }
  | { kind: "vecWidenShift"; op: "sshll" | "ushll" | "shll"; a: Arm64VecExpr; srcSize: 0 | 1 | 2; shift: number; q: 0 | 1 }
  | { kind: "vecWidenAdd"; op: "saddl" | "uaddl" | "saddw" | "uaddw"; a: Arm64VecExpr; b: Arm64VecExpr; srcSize: 0 | 1 | 2; q: 0 | 1 }
  | { kind: "vecWidenMul"; op: Arm64VecWidenMulOp; a: Arm64VecExpr; b: Arm64VecExpr; acc?: Arm64VecExpr; srcSize: 0 | 1 | 2; q: 0 | 1 }
  | { kind: "vecDot"; signed: boolean; acc: Arm64VecExpr; a: Arm64VecExpr; b: Arm64VecExpr; q: 0 | 1 };

export type Arm64Expr =
  | { kind: "const"; width: Arm64Width; value: U64Word }
  | { kind: "reg"; place: Arm64RegPlace }
  | { kind: "tmp"; id: number; width: Arm64Width }
  | { kind: "load"; addr: Arm64Addr; width: number; signed: boolean; resultWidth: Arm64Width }
  | { kind: "vecExtractGpr"; src: Arm64VecExpr; size: 0 | 1 | 2 | 3; idx: number; signed: boolean; width: Arm64Width }
  | { kind: "pcAddr"; pcOffset: number; disp: number; pageAlign: boolean }
  | { kind: "unop"; op: Arm64UnOp; width: Arm64Width; x: Arm64Expr }
  | { kind: "binop"; op: Arm64BinOp; width: Arm64Width; a: Arm64Expr; b: Arm64Expr }
  | { kind: "madd"; width: Arm64Width; negate: boolean; mul1: Arm64Expr; mul2: Arm64Expr; acc: Arm64Expr }
  | { kind: "mulLong"; signed: boolean; negate: boolean; mul1: Arm64Expr; mul2: Arm64Expr; acc: Arm64Expr }
  | { kind: "shiftMod"; width: Arm64Width; shift: Arm64ShiftKind; amount: number; x: Arm64Expr }
  | { kind: "extMod"; width: Arm64Width; extend: Arm64ExtendKind; amount: number; x: Arm64Expr }
  | { kind: "zext"; fromWidth: 8 | 16 | 32; toWidth: Arm64Width; x: Arm64Expr }
  | { kind: "sext"; fromWidth: 8 | 16 | 32; toWidth: Arm64Width; x: Arm64Expr }
  | { kind: "bitfield"; op: "ubfm" | "sbfm" | "bfm"; width: Arm64Width; immr: number; imms: number; src: Arm64Expr; dst: Arm64Expr }
  | { kind: "extr"; width: Arm64Width; lsb: number; hi: Arm64Expr; lo: Arm64Expr }
  | { kind: "movk"; width: Arm64Width; shift: number; imm16: number; old: Arm64Expr }
  | { kind: "csel"; op: "csel" | "csinc" | "csinv" | "csneg"; width: Arm64Width; cc: string; ifTrue: Arm64Expr; ifFalse: Arm64Expr };

export type Arm64FlagSpec =
  | { kind: "none" }
  | { kind: "add"; width: Arm64Width; lhs: Arm64Expr; rhs: Arm64Expr; summary: FlagEffect }
  | { kind: "sub"; width: Arm64Width; lhs: Arm64Expr; rhs: Arm64Expr; summary: FlagEffect }
  | { kind: "adc"; width: Arm64Width; lhs: Arm64Expr; rhs: Arm64Expr; summary: FlagEffect }
  | { kind: "sbc"; width: Arm64Width; lhs: Arm64Expr; rhs: Arm64Expr; summary: FlagEffect }
  | { kind: "logic"; width: Arm64Width; result: Arm64Expr; summary: FlagEffect }
  | { kind: "ccmp"; op: "ccmp" | "ccmn"; width: Arm64Width; cc: string; nzcvImm: number; lhs: Arm64Expr; rhs: Arm64Expr };

export type Arm64Stmt =
  | { kind: "let"; id: number; width: Arm64Width; expr: Arm64Expr }
  | { kind: "writeReg"; place: Arm64RegPlace; value: Arm64Expr }
  | { kind: "writeVec"; reg: number; value: Arm64VecExpr }
  | { kind: "store"; addr: Arm64Addr; width: number; value: Arm64Expr }
  | { kind: "storeVec"; addr: Arm64Addr; bytes: 1 | 2 | 4 | 8 | 16; value: Arm64VecExpr; requiredAlign?: 1 | 16 }
  | { kind: "loadVecMulti"; baseReg: number; nregs: 1 | 2 | 3 | 4; bytesPerReg: 8 | 16; addr: Arm64Addr; requiredAlign?: 1 | 16 }
  | { kind: "storeVecMulti"; baseReg: number; nregs: 1 | 2 | 3 | 4; bytesPerReg: 8 | 16; addr: Arm64Addr; requiredAlign?: 1 | 16 }
  | { kind: "setFlags"; spec: Arm64FlagSpec }
  | { kind: "branch"; target: number }
  | { kind: "branchIndirect"; reg: Arm64RegPlace }
  | { kind: "branchCond"; cc: string; target: number; fallthrough: number }
  | { kind: "branchZero"; width: Arm64Width; nonZero: boolean; reg: Arm64RegPlace; target: number; fallthrough: number }
  | { kind: "branchBit"; nonZero: boolean; bit: number; reg: Arm64RegPlace; target: number; fallthrough: number }
  | { kind: "call"; target: number; returnOffset: number }
  | { kind: "ret"; reg: Arm64RegPlace }
  | { kind: "nop" }
  | { kind: "touch"; reads: readonly string[]; memReads: readonly MemAccess[] }
  | { kind: "havocReg"; place: Arm64RegPlace; reason: string; stackDelta?: number; condition?: string }
  | { kind: "havocMem"; access: MemAccess; reason: string }
  | { kind: "havocFlags"; effect: FlagEffect; reason: string }
  | { kind: "sideEffect"; opName: string; reason: string };

export type LiftedArm64Insn = {
  offset: number;
  length: number;
  bytesHex: string;
  opClass: string;
  opName: string;
  tier: IrTier;
  havocReasons: readonly string[];
  stmts: readonly Arm64Stmt[];
  opWidth: OperandWidth;
  srcWidth: OperandWidth;
  dstSubReg: SubRegKind | null;
  srcSubReg: SubRegKind | null;
};

export function isExactArm64Tier(lifted: LiftedArm64Insn): boolean {
  return lifted.tier === "exact";
}

export function hasArm64Havoc(lifted: LiftedArm64Insn): boolean {
  if (lifted.tier === "havoc") return true;
  for (let i = 0; i < lifted.stmts.length; i++) {
    const k = (lifted.stmts[i] as Arm64Stmt).kind;
    if (k === "havocReg" || k === "havocMem" || k === "havocFlags" || k === "sideEffect") {
      return true;
    }
  }
  return false;
}

/**
 * Enforces the two-tier contract for ARM64:
 *   - `verifier` accepts both `exact` and `havoc`.
 *   - `eval`, `prover`, and `emulator` refuse `havoc` fail-closed.
 */
export function requireArm64TierForConsumer(
  lifted: LiftedArm64Insn,
  consumer: IrConsumer,
): { ok: true } | { ok: false; code: "ir-havoc-refused"; message: string } {
  if (consumer === "verifier") return { ok: true };
  if (hasArm64Havoc(lifted)) {
    const why = lifted.havocReasons.length > 0 ? lifted.havocReasons.join(", ") : lifted.opName;
    return {
      ok: false,
      code: "ir-havoc-refused",
      message: `${consumer} refuses havoc-tier arm64 instruction ${lifted.opName} at offset ${String(lifted.offset)} (${why})`,
    };
  }
  return { ok: true };
}
