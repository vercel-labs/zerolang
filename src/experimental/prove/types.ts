/**
 * Closed types for `--experimental=prove`: the `zerolang-spec-v1` structured AST,
 * imported contract facts, and bounded concrete evaluator reports.
 *
 * Uses closed discriminated unions and exact `(lo, hi)` unsigned 32-bit pairs for
 * 64-bit/65-bit literals so Node 24 and `scriptc --strict` share identical semantics
 * with zero `BigInt` or dynamic-tier fallbacks.
 */

export const SPEC_SCHEMA = "zerolang-spec-v1";
export const PROOF_RECEIPT_SCHEMA = "zerolang-proof-receipt-v2";
export const PROOF_RECEIPT_LEGACY_SCHEMA = "zerolang-proof-receipt-v1";
export const MAX_SPEC_DEPTH = 32;
export const DEFAULT_QUANTIFIER_CAP = 65_536;
export const MAX_QUANTIFIER_CAP = 1_000_000;

export type SpecSort = "u8" | "u32" | "u64" | "u65" | "bool";

/** Exact 65-bit unsigned integer as `(lo, hi, bit64)` where `lo` and `hi` are u32 and `bit64` is 0 or 1. */
export type U65 = {
  lo: number;
  hi: number;
  bit64: number;
};

export type SpecSpanExpr =
  | { op: "const"; value: number }
  | { op: "param"; name: string }
  | { op: "add"; a: SpecSpanExpr; b: SpecSpanExpr }
  | { op: "sub"; a: SpecSpanExpr; b: SpecSpanExpr }
  | { op: "mul"; a: SpecSpanExpr; b: SpecSpanExpr };

export type SpecParam =
  | {
      name: string;
      kind: "int";
      sort: "u8" | "u32" | "u64";
      min: U65 | null;
      max: U65 | null;
      /** Architectural register declared by `--contract` (e.g. `"rsi"`), if imported from a contract. */
      abiReg?: string;
    }
  | {
      name: string;
      kind: "ptr";
      elem: "u8" | "u64";
      access: "read" | "write" | "readwrite";
      spanExpr: SpecSpanExpr | null;
      spanParam: string | null;
      fixedSpan: number | null;
      nullable: boolean;
      /** Architectural register declared by `--contract` (e.g. `"rdi"`), if imported from a contract. */
      abiReg?: string;
    };

export type SpecResult = {
  name: string;
  sort: SpecSort;
  /** Architectural register declared by `--contract` (e.g. `"rax"`), if imported from a contract. */
  abiReg?: string;
};

export type SpecBinaryOp =
  | "add"
  | "sub"
  | "mul"
  | "udiv"
  | "urem"
  | "bitand"
  | "bitor"
  | "bitxor"
  | "shl"
  | "lshr"
  | "ashr";

export type SpecCmpOp = "eq" | "ne" | "ult" | "ule" | "ugt" | "uge";

export type SpecExpr =
  | { op: "param"; name: string }
  | { op: "result"; name: string }
  | { op: "var"; name: string }
  | { op: "let"; name: string }
  | { op: "acc" }
  | { op: "elem" }
  | { op: "elem2" }
  | { op: "lit"; sort: SpecSort; raw: string; value: U65; boolValue: boolean }
  | { op: "bin"; binOp: SpecBinaryOp; a: SpecExpr; b: SpecExpr }
  | { op: "bitnot"; x: SpecExpr }
  | { op: "zext"; target: "u32" | "u64" | "u65"; x: SpecExpr }
  | { op: "sext"; target: "u32" | "u64" | "u65"; x: SpecExpr }
  | { op: "trunc"; target: "u8" | "u32" | "u64"; x: SpecExpr }
  | { op: "cmp"; cmpOp: SpecCmpOp; a: SpecExpr; b: SpecExpr }
  | { op: "and"; args: SpecExpr[] }
  | { op: "or"; args: SpecExpr[] }
  | { op: "not"; x: SpecExpr }
  | { op: "ite"; cond: SpecExpr; thenExpr: SpecExpr; elseExpr: SpecExpr }
  | { op: "load"; width: 1 | 8; mem: "pre" | "post"; ptr: string; off: SpecExpr }
  | { op: "quant"; quant: "forall" | "exists"; varName: string; lo: SpecExpr; hi: SpecExpr; body: SpecExpr }
  | { op: "fold_at"; name: string; index: SpecExpr }
  | { op: "mem_unchanged_all" }
  | { op: "frame_outside"; ptr: string; off: SpecExpr; len: SpecExpr }
  | { op: "reg"; name: string; sort: "u8" | "u32" | "u64" }
  /** A register's value at routine entry (`s0_<name>`); hints only, never portable spec.json. */
  | { op: "entry_reg"; name: string; sort: "u8" | "u32" | "u64" }
  | { op: "flag"; name: string }
  | { op: "vec_broadcast_eq"; reg: string; value: SpecExpr }
  | { op: "vec_eq"; reg: string; hex: string }
  | { op: "vec_lane"; reg: string; laneBits: 8 | 16 | 32 | 64; index: number; sort: "u8" | "u32" | "u64" }
  | { op: "vec_lane_sum"; reg: string; laneBits: 8 | 16 | 32 | 64 };

export type SpecLet = {
  name: string;
  expr: SpecExpr;
  sort: SpecSort;
};

export type SpecFold = {
  name: string;
  elem: "u8" | "u64le";
  ptr: string;
  ptr2?: string | null;
  count: string;
  init: SpecExpr;
  step: SpecExpr;
  sort: SpecSort;
};

export type SpecSecretScope = "value" | "pointee" | "both";

export type SpecSecretClassification = "public" | "secret" | "declassified";

export type SpecSecretParam = {
  name: string;
  scope: SpecSecretScope;
};

export type SpecSecretReturn = {
  name: string;
  classification: SpecSecretClassification;
  reason: string | null;
};

export type SpecByteSpanRef =
  | { kind: "const"; value: number }
  | { kind: "param"; name: string };

export type SpecSecretOutput = {
  ptr: string;
  offBytes: SpecByteSpanRef;
  lenBytes: SpecByteSpanRef;
  classification: "secret" | "declassified";
  reason: string | null;
};

export type SpecSecretEraseMemory = {
  ptr: string;
  offBytes: SpecByteSpanRef;
  lenBytes: SpecByteSpanRef;
};

export type SpecSecretErase = {
  registers: "all_non_return";
  flags: true;
  stack: "allocated_and_red_zone";
  memory: SpecSecretEraseMemory[];
};

export type SpecSecrets = {
  params: SpecSecretParam[];
  returns: SpecSecretReturn[];
  outputs: SpecSecretOutput[];
  erase: SpecSecretErase;
};

export type RoutineSpec = {
  schema: "zerolang-spec-v1";
  contractId: string | null;
  params: SpecParam[];
  returns: SpecResult[];
  lets: SpecLet[];
  folds: SpecFold[];
  requires: SpecExpr[];
  ensures: SpecExpr[];
  secrets?: SpecSecrets | null;
  stackBytes: number;
  redZoneBytes: number;
  disjointPairs: [string, string][];
  contractPreserves?: string[];
};

export type SpecParseFailure = {
  ok: false;
  code: string;
  message: string;
};

export type SpecParseSuccess = {
  ok: true;
  spec: RoutineSpec;
};

export type SpecParseResult = SpecParseSuccess | SpecParseFailure;

export type EvalBufferCase = {
  name: string;
  base: U65;
  preBytes: Uint8Array;
  postBytes: Uint8Array;
};

export type EvalScalarBinding = {
  name: string;
  sort: SpecSort;
  value: U65;
  boolValue: boolean;
};

export type ConcreteEvalCase = {
  name: string;
  scalars: EvalScalarBinding[];
  buffers: EvalBufferCase[];
  outputs: EvalScalarBinding[];
};

export type ClauseOutcome = {
  kind: "requires" | "ensures";
  index: number;
  ok: boolean;
  code: string;
  message: string;
};

export type CaseEvalOutcome = {
  name: string;
  ok: boolean;
  code: string;
  message: string;
  failedClause: ClauseOutcome | null;
};

export type EvalSuiteReport = {
  ok: boolean;
  code: string;
  message: string;
  total: number;
  passed: number;
  failed: number;
  maxIters: number;
  cases: CaseEvalOutcome[];
};
