/**
 * Barrel exports for the experimental `prove` feature (Steps L1 & L2).
 */
export { discoverAnatomyProofTarget, type AnatomyArch, type AnatomyDiscoveryInput, type AnatomyDiscoveryResult } from "./anatomy.ts";
export { PROVE_FEATURE } from "./cli.ts";
export { cmpU65, evaluateCase, evaluateCasesJson } from "./eval.ts";
export { formatExpr, formatSpecInfix } from "./format.ts";
export {
  HINTS_SCHEMA,
  MAX_CUTPOINTS,
  arm64SubRegForSort,
  canonicalArm64Flag,
  canonicalArm64RegBase,
  isValidArm64Flag,
  isValidArm64Reg,
  parseProofHints,
  validateArm64LocForSort,
  type HintInvariant,
  type HintsParseResult,
  type ProofHints,
  type ProofTarget,
} from "./hints.ts";
export { fitsSort, parseAndValidateSpec, parseExprForHints, parseU65String, u65FromSafeInt, u65Zero } from "./schema.ts";
export { emitArm64DiffCheckSmt2, emitArm64ProofVcs, type Arm64ConcreteState } from "./smt-arm64.ts";
export { emitWasm32ProofVcs } from "./smt-wasm32.ts";
export { computeCutpointSccs, emitX64ProofVcs, type SmtVc, type SmtVcKind, type VcEmitResult } from "./smt-x64.ts";
export { clampSolverTimeout, resolveSolver, runSmt2, type ActiveSolver, type SmtCheckResult, type SolverChoice } from "./solver.ts";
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
