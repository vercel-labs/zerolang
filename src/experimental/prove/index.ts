/**
 * Barrel exports for the experimental `prove` feature (Step L1).
 */
export { PROVE_FEATURE } from "./cli.ts";
export { cmpU65, evaluateCase, evaluateCasesJson } from "./eval.ts";
export { formatExpr, formatSpecInfix } from "./format.ts";
export { fitsSort, parseAndValidateSpec, parseU65String, u65FromSafeInt, u65Zero } from "./schema.ts";
export {
  DEFAULT_QUANTIFIER_CAP,
  MAX_QUANTIFIER_CAP,
  MAX_SPEC_DEPTH,
  SPEC_SCHEMA,
  type CaseEvalOutcome,
  type ClauseOutcome,
  type ConcreteEvalCase,
  type EvalBufferCase,
  type EvalScalarBinding,
  type EvalSuiteReport,
  type RoutineSpec,
  type SpecBinaryOp,
  type SpecCmpOp,
  type SpecExpr,
  type SpecFold,
  type SpecLet,
  type SpecParam,
  type SpecParseFailure,
  type SpecParseResult,
  type SpecParseSuccess,
  type SpecResult,
  type SpecSort,
  type SpecSpanExpr,
  type U65,
} from "./types.ts";
