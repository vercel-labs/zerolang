/**
 * Shared decoded-instruction types used across decoders, the verifier, the formatter, the
 * linter, the offset proposer, and the LSP.
 *
 * This module carries types only and has no runtime dependency on any architecture decoder.
 */

export type RegisterWidth = 8 | 16 | 32 | 64;
export type VectorWidth = 128 | 256 | 512;
export type OperandWidth = RegisterWidth | VectorWidth;

export type MemAccess = {
  kind: "read" | "write" | "readwrite";
  base: string | null;
  index: string | null;
  scale: number;
  disp: number;
  width: number;
  ripRelative: boolean;
  /** True when a 32-bit index register is sign-extended (AArch64 SXTW). */
  indexSigned32?: boolean;
};

export type WritebackMode = "none" | "pre" | "post";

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
  /** The second source of a three-operand vector form, or null. */
  srcReg2: string | null;
  readsRegs: string[];
  writesRegs: string[];
  branchTarget: number | null;
  branchKind: BranchKind | null;
  memAccess: MemAccess[];
  immediate: number | null;
  stackDelta: number;
  terminates: boolean;
  conditional: boolean;
  /** The instruction carries a lock prefix. */
  lockPrefix: boolean;
  /** True when a source register carries a non-identity shift or extend modifier. */
  operandModifier: boolean;
  /** Addressing writeback mode for pre-index or post-index load/store instructions. */
  writeback: WritebackMode;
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

export type OracleInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
};

export type OracleDecodeFailure = {
  ok: false;
  offset: number;
  bytesHex: string;
  message: string;
};

export type OracleDecodeResult = { ok: true; insns: OracleInsn[] } | OracleDecodeFailure;
