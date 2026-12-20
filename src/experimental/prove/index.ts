/**
 * Barrel exports for the experimental `prove` feature (Steps L1 & L2).
 */
export { discoverAnatomyProofTarget, type AnatomyArch, type AnatomyDiscoveryInput, type AnatomyDiscoveryResult } from "./anatomy.ts";
export { PROVE_FEATURE } from "./cli.ts";
export { cmpU65, evaluateCase, evaluateCasesJson } from "./eval.ts";
export { formatExpr, formatSpecInfix } from "./format.ts";
export { HINTS_SCHEMA, MAX_CUTPOINTS, parseProofHints, type HintInvariant, type HintsParseResult, type ProofHints } from "./hints.ts";
export { fitsSort, parseAndValidateSpec, parseExprForHints, parseU65String, u65FromSafeInt, u65Zero } from "./schema.ts";
export { emitWasm32ProofVcs } from "./smt-wasm32.ts";
export {
  buildCalleeScalarBoundObligations,
  collectCalleeClobberRegs,
  computeCutpointSccs,
  emitCalleeSummaryEntailmentVcs,
  emitX64ProofVcs,
  type CalleeExpectedInputBinding,
  type SmtVc,
  type SmtVcKind,
  type VcEmitResult,
} from "./smt-x64.ts";
export { clampSolverTimeout, resolveSolver, runSmt2, type ActiveSolver, type SmtCheckResult, type SolverChoice } from "./solver.ts";
export {
  X64_LATENCY_TABLE,
  assumedCpuFeatureForModel,
  conditionFlagsMask,
  latencyTableSha256,
  lookupX64FlagSpec,
  lookupX64ImplicitSpec,
  lookupX64Latency,
  transferTablesSha256,
  verifySideChannelX64,
  type CtModelId,
  type DeclassifiedEntry,
  type FlagSpec,
  type ImplicitOpSpec,
  type LatencyRow,
  type LatencyVerdict,
  type SecretErasureStatus,
  type SideChannelReceipt,
  type SideChannelResult,
  type SideChannelSuccess,
  type SideChannelViolation,
  type Tier2EraseObligation,
} from "./side-channel/index.ts";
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
  type SpecByteSpanRef,
  type SpecCmpOp,
  type SpecExpr,
  type SpecFold,
  type SpecLet,
  type SpecParam,
  type SpecParseFailure,
  type SpecParseResult,
  type SpecParseSuccess,
  type SpecResult,
  type SpecSecretClassification,
  type SpecSecretErase,
  type SpecSecretEraseMemory,
  type SpecSecretOutput,
  type SpecSecretParam,
  type SpecSecretReturn,
  type SpecSecretScope,
  type SpecSecrets,
  type SpecSort,
  type SpecSpanExpr,
  type U65,
} from "./types.ts";
