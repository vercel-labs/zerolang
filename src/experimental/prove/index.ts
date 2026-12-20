/**
 * Barrel exports for the experimental `prove` feature (Steps L1 & L2).
 */
export { discoverAnatomyProofTarget, type AnatomyArch, type AnatomyDiscoveryInput, type AnatomyDiscoveryResult } from "./anatomy.ts";
export { PROVE_FEATURE } from "./cli.ts";
export { cmpU65, evaluateCase, evaluateCasesJson } from "./eval.ts";
export { formatExpr, formatSpecInfix } from "./format.ts";
export { HINTS_SCHEMA, MAX_CUTPOINTS, parseProofHints, type HintInvariant, type HintsParseResult, type ProofHints } from "./hints.ts";
export { fitsSort, parseAndValidateSpec, parseExprForHints, parseU65String, u65FromSafeInt, u65Zero } from "./schema.ts";
export {
  checkVcReduction,
  parseSmtScript,
  sexprEquals,
  sexprKey,
  type ParseSmtResult,
  type ReductionCheckResult,
  type SExpr,
} from "./reduction-check.ts";
export { emitWasm32ProofVcs } from "./smt-wasm32.ts";
export { computeCutpointSccs, emitX64ProofVcs, type SmtVc, type SmtVcKind, type VcEmitResult } from "./smt-x64.ts";
export {
  clampSolverTimeout,
  computeQuerySetDigest,
  createVcDeadline,
  elapsedBudgetMs,
  remainingBudgetMs,
  resolveSolver,
  runSmt2,
  sha256Smt,
  solveVcBatchWithEvidence,
  solveVcWithEvidence,
  type ActiveSolver,
  type BatchVcOutcome,
  type QueryRunner,
  type ReductionStatus,
  type SmtCheckResult,
  type SmtCheckStatus,
  type SolveVcOptions,
  type SolvedQueryRecord,
  type SolvedQueryRole,
  type SolverChoice,
  type VcDeadline,
  type VcSolveInput,
  type VcSolveResult,
} from "./solver.ts";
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
