/**
 * Shared decoded-instruction types used across decoders, the verifier, the formatter, the
 * linter, the offset proposer, and the LSP.
 *
 * This module carries types only and has no runtime dependency on any architecture decoder.
 */

export type RegisterWidth = 8 | 16 | 32 | 64;
export type VectorWidth = 128 | 256 | 512;
export type OperandWidth = RegisterWidth | VectorWidth;

export type RequiredAlign = 1 | 2 | 4 | 8 | 16 | 32 | 64;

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
  /** Architectural byte alignment required by the instruction encoding (1, 2, 4, 8, 16, 32, or 64). */
  requiredAlign?: RequiredAlign;
};

export type WritebackMode = "none" | "pre" | "post";

export type BranchKind = "jmp" | "jcc" | "ret" | "call";

export type SubRegKind = "full64" | "low32" | "low16" | "low8" | "high8";

export type FlagEffect = "none" | "cmp" | "test" | "zero_only" | "clobber";

/** Encoding form of the shift or rotate count operand on x86-64. */
export type ShiftCountKind = "imm" | "one" | "reg";

export type Arm64ShiftKind = "lsl" | "lsr" | "asr" | "ror";
export type Arm64ExtendKind = "uxtb" | "uxth" | "uxtw" | "uxtx" | "sxtb" | "sxth" | "sxtw" | "sxtx";

/**
 * The modifier an AArch64 three-address instruction applies to its second source register
 * (`Rm`): a shifted-register shift, or an extended-register extension and its left shift.
 * It is decoded structurally, so an abstract evaluator can apply the same operation to a
 * value bound instead of treating `Rm` as the register's raw contents.
 */
export type Arm64OperandModifier =
  | { kind: "shift"; shift: Arm64ShiftKind; amount: number }
  | { kind: "extend"; extend: Arm64ExtendKind; amount: number };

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
  /**
   * Exact low and high unsigned 32-bit halves (`0..0xffffffff`, representing `lo + hi * 2^32`)
   * of a 64-bit or wide/bitmask immediate, preserved without `BigInt` (`scriptc --strict` safe)
   * even when the value falls outside IEEE-754's exact safe-integer range `[-2^53+1, 2^53-1]`
   * (where `immediate` stays `null`). Both are `null` when no wide/bitmask immediate is decoded.
   */
  immediateLo: number | null;
  immediateHi: number | null;
  condition: string | null;
  dstReg: string | null;
  srcReg: string | null;
  /** The second source of a three-operand vector form, or null. */
  srcReg2: string | null;
  /** The third source (accumulator) of a four-operand AArch64 form such as `madd`, when present. */
  srcReg3?: string | null;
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
  /**
   * The modifier on the second source register (`Rm`) when the instruction has one and
   * the decoder can name it, else null. Absent for architectures with no such operand.
   */
  src2Modifier?: Arm64OperandModifier | null;
  /** Addressing writeback mode for pre-index or post-index load/store instructions. */
  writeback: WritebackMode;
  /** Bitfield LSB position for AArch64 `ubfx`/`ubfiz`/`movk`, when decoded. */
  bitfieldLsb?: number;
  /** Bitfield width in bits for AArch64 `ubfx`/`ubfiz`/`movk`, when decoded. */
  bitfieldWidth?: number;
  /** True when an x86-64 instruction carries a 0x67 32-bit address-size override prefix. */
  addr32?: boolean;
  /** Segment override prefix (`fs` for 0x64, `gs` for 0x65) when present on x86-64. */
  segPrefix?: "fs" | "gs";
  /** Canonical per-form key `(encoding:opName:operandShape)` derived by the decoder. */
  formKey?: string;
  /** Count operand form for x86-64 shift and rotate instructions ("imm", "one", or "reg"). */
  shiftCountKind?: ShiftCountKind | null;
  /** Explicit control or count register for x86-64 BMI forms (`bzhi`, `bextr`, `shlx`). */
  ctrlReg?: string | null;
  /** EVEX opmask register index (`1..7` for `k1..k7`) when an EVEX instruction carries a non-zero writemask. */
  evexMask?: number;
  /** True when an EVEX instruction carries zeroing masking (`{z}`, P2.7 == 1). */
  evexZeroing?: boolean;
  /** True when an EVEX instruction carries an embedded memory broadcast (`EVEX.b = 1` with `mod !== 3`, `{1toN}`). */
  evexBroadcast?: boolean;
  /** Ordered AArch64 NEON operand vector arrangements (`["8h", "8b", "8b"]`, `["4s", "16b", "16b"]`, etc.) when decoded. */
  vecArrangements?: readonly string[];
};

export type DecodeFailure = {
  ok: false;
  code: string;
  offset: number;
  bytesHex: string;
  message: string;
  /** Optional structured reason (such as `"unimplemented-opcode"`). */
  reason?: string;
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
