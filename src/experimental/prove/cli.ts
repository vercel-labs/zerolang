/**
 * Experimental feature registration and CLI command handlers for `prove` (Steps L1 & L2):
 *   - `zero --experimental=prove spec-check --spec <path> [--contract <path>]`
 *   - `zero --experimental=prove spec-fmt --spec <path> [--contract <path>]`
 *   - `zero --experimental=prove spec-eval --spec <path> --cases <path> [--contract <path>] [--max-iters <n>]`
 *   - `zero --experimental=prove prove --hex <path> [--offset <hex> --length <n>] --spec <path> [--contract <path>] [--hints <path>] [--profile <id>] [--emit-smt2 <dir>] [--solver none|z3|bitwuzla|auto] [--timeout-ms <n>]`
 *
 * Commands return `ExperimentalResult` and write nothing directly. The experimental
 * registry appends `"experimental": "prove"` to every JSON report.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join } from "node:path";

import { AARCH64_ARCH, X86_64_ARCH } from "../../arch/descriptor.ts";
import {
  PROVE_CT_MODEL_IDS,
  isCtModelId,
  isProofTarget,
  type ProofTarget,
} from "../../arch/targets.ts";
import { MAX_JSON_CHARS, asObj, asString, canonicalJsonValue, objGet, parseJson } from "../../catalog/json.ts";
import { resolveV3BundleContext } from "../../catalog/layout.ts";
import { readBundleContractJson } from "../../catalog/validate.ts";
import { validateContract, type RoutineContract } from "../../catalog/schema.ts";
import { validateWasmContract } from "../../catalog/wasm-contract.ts";
import { decodeArm64Leaf } from "../../verify/decode-arm64.ts";
import { isProveFunctionalSupportedProfile, profileScope } from "../../verify/isa-policy.ts";
import { commonProfileRefusal } from "../../verify/isa-profile.ts";
import { FUNC_V2_PROFILE, profileById, verifyLeaf, verifyLeafWithStates, type LeafProfile } from "../../verify/index.ts";
import { LEAF_ARM64_PROFILE, arm64NormalizeReg, arm64ProfileById } from "../../verify/isa-arm64.ts";
import { discoverJumpTables, type JumpTableContext } from "../../verify/jump-tables.ts";
import { parseHexSource } from "../../verify/parse-hex.ts";
import { parseHexWithGaps } from "../../verify/source-map.ts";
import { decodeWasmModule } from "../../wasm/decode.ts";
import { hasAnyWasmFeature, parseWasmFeaturesFromArgv, wasmFeatureList } from "../../wasm/types.ts";
import {
  WASM32_SIMD_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_THREADS_PROFILE,
} from "../../wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../../wasm/verify-leaf.ts";
import type { ExperimentalFeature, ExperimentalResult } from "../registry.ts";
import {
  I64_OUT,
  WASM_PAGE_BYTES,
  decodeWasmModule as decodeInterpWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
  parseI64Text,
  prepareCallByIndex,
  run as runInterpInstance,
  type HostMemory,
  type ImportEntry,
  type WasmValue,
} from "../../wasm/interp/index.ts";
import type { ProofCounterexample } from "./counterexample.ts";
import { discoverAnatomyProofTarget } from "./anatomy.ts";
import {
  buildJumpTableCacheBindings,
  clearProofCache,
  computeProofCacheKey,
  defaultProveCacheDir,
  PROVE_CACHE_DEFAULT_MAX_MB,
  PROVE_CACHE_SCHEMA,
  readProofCacheEntry,
  writeProofCacheEntry,
  type CachedProofRecord,
  type CachedVcReport,
  type ProofCacheJumpTableBinding,
  type ProofCacheReceipt,
} from "./cache.ts";
import {
  formatCompactSpecJson,
  parseCompactExpr,
  parseCompactSpecJson,
  specExprToCanonicalJson,
} from "./compact-expr.ts";
import type { DeployablePolicyId } from "../../verify/assurance-policy.ts";
import { isDeployablePolicyId, verifyCalleeReceiptForComposition, verifyProofReceiptFile } from "./verify-receipt.ts";
import { evaluateCasesJson } from "./eval.ts";
import { defaultFpEnvForTarget } from "./fp-smt.ts";
import { formatSpecInfix } from "./format.ts";
import {
  buildProveDag,
  defaultProveAllJobs,
  discoverProveAllTargetsInDir,
  executeProveAllDag,
  formatProveAllEventJson,
  loadProveAllManifest,
  PROVE_ALL_EVENT_SCHEMA,
  type ProveAllOutputFormat,
  type ProveAllSharedOptions,
  type ProveAllStreamEvent,
  type ProveAllTargetSpec,
} from "./prove-all.ts";
import { canonicalX64RegBase, computeBindingsSha256, parseProofHints, subRegForSort, type CalleeImplicitParam, type CalleeSummaryHint, type ProofHints, type WasmCalleeSummaryHint } from "./hints.ts";
import {
  evaluateRelaxedDivergenceAsync,
  evaluateRelaxedDivergenceSync,
  formatRelaxedDivergenceMessage,
  type EvaluateRelaxedDivergenceResult,
  type RelaxedDivergencePlan,
  type RelaxedDivergenceReport,
} from "./relaxed-divergence.ts";
import { parseAndValidateSpec } from "./schema.ts";
import { buildProofScaffold } from "./scaffold.ts";
import { evaluateSpecStrength } from "./spec-strength.ts";
import {
  verifySideChannelArm64,
  verifySideChannelWasm32,
  verifySideChannelWasm32Threads,
  verifySideChannelWasm64,
  verifySideChannelWasm64Threads,
  verifySideChannelX64,
  type Arm64CtModelId,
  type CtModelId,
  type SecretErasureStatus,
  type SideChannelReceipt,
  type SideChannelSuccess,
  type Wasm32CtModelId,
  type Wasm64CtModelId,
  type WasmThreadsCtModelId,
} from "./side-channel/index.ts";
import { emitArm64CalleeSummaryEntailmentVcs, emitArm64ProofVcs, resolveArm64Bindings } from "./smt-arm64.ts";
import { isArm64FpMnemonic, isX64FpMnemonic } from "./smt-fp-native.ts";
import { parseWasmOwnershipJson, type WasmOwnershipSpec } from "../../wasm/ownership.ts";
import {
  isConditionalConcurrencyModel,
  parseWasmRelyGuaranteeJson,
  type WasmRelyGuaranteeSpec,
} from "./wasm-threads-rg.ts";
import {
  calleeAbiForTarget,
  collectArm64CalleeClobberRegs,
  liftPureScalarCalleeExprToCaller,
  MAX_CALLEE_NESTING_DEPTH,
  mergeAssumptionLedgers,
  refuseConditionalCalleeInUnconditionalCaller,
  resolveParamRegBindingForTarget,
  type CalleeTargetArch,
} from "./callee-common.ts";
import {
  buildWasmBindings,
  emitWasm32ProofVcs,
  emitWasm32ThreadsProofVcs,
  emitWasm64ProofVcs,
  emitWasm64ThreadsProofVcs,
  resolveWasmFuncBody,
  wasmTypeToSym,
  type WasmFpModel,
  type WasmSymType,
  type WasmThreadsConcurrencyModel,
} from "./smt-wasm32.ts";
import { collectCalleeClobberRegs, decodeReachableX64, emitCalleeSummaryEntailmentVcs, emitX64ProofVcs, resolveX64Bindings, validateRoRegionsAgainstCode, type CalleeExpectedInputBinding, type ProveCallerStackWindow } from "./smt-x64.ts";
import {
  clampSolverRlimit,
  clampSolverTimeout,
  computeQuerySetDigest,
  DEFAULT_SOLVER_SEED,
  MAX_SOLVER_RLIMIT,
  MAX_SOLVER_SEED,
  MAX_SOLVER_TIMEOUT_MS,
  MIN_SOLVER_RLIMIT,
  normalizeSolverSeed,
  probeSolverBinary,
  resolveSolverPlan,
  SOLVER_INSTALL_HINT,
  solveVcBatchWithEvidence,
  solveVcBatchWithEvidenceAsync,
  type ActiveSolver,
  type BatchVcOutcome,
  type CrosscheckSummary,
  type ReductionStatus,
  type ResolvedSolverPlan,
  type SolvedQueryRecord,
  type SolverChoice,
  type SolverMode,
  type VcSolveInput,
} from "./solver.ts";
import {
  attestSolverBinary,
  buildProofAssumptionLedger,
  buildProofSealPayload,
  buildProofSubject,
  routineOnlyPathCoverage,
  trySealProofReceipt,
  type ProofAssumptionEntry,
  type ProofCallerStackWindowSeal,
  type ProofFpEnvSeal,
  type ProofPathCoverage,
  type ProofResolvedBindings,
  type ProofSubject,
  type SolverProvenance,
} from "./attestation.ts";
import {
  evaluateEntryWitnessPlanAsync,
  evaluateEntryWitnessPlanSync,
  isEligibleForEntryWitness,
  type EntryWitnessPlan,
} from "./path-coverage.ts";
import { IR_X64_SCHEMA } from "../../verify/ir-x64.ts";
import {
  MAX_FOREIGN_ELF_BYTES,
  buildSymbolSubjectAndProvenance,
  deriveUniqueElfExecutableVaForSlice,
  parseForeignElf,
  readForeignElfFileBounded,
  resolveElfExecutableRange,
  resolveElfSymbol,
  type ElfSymbolEntry,
  type ParsedForeignElf,
  type ResolvedElfSymbol,
} from "../../foreign/elf-symbols.ts";
import {
  MAX_FOREIGN_PE_BYTES,
  checkPeSymbolRelocationFree,
  parseForeignPe,
  readForeignPeFileBounded,
  resolvePeSymbol,
  type ParsedForeignPe,
  type ResolvedPeSymbol,
} from "../../foreign/pe-symbols.ts";
import {
  MAX_FOREIGN_FAT_MACHO_BYTES,
  checkMachOSymbolFixupFree,
  normalizeMachOArchSelector,
  parseForeignMachO,
  readForeignMachOFileBounded,
  resolveMachOSymbol,
  type ForeignMachOArchSelector,
  type ParsedForeignMachO,
  type ResolvedMachOSymbol,
} from "../../foreign/macho-symbols.ts";
import { archById, type ArchDescriptor } from "../../arch/descriptor.ts";
import { defaultProfileForArch } from "../../arch/dispatch.ts";
import {
  defaultForeignProveBindings,
  foreignAbiSpecFor,
  isForeignAbiId,
  isGuestExecForeignSignature,
  resolveForeignAbiContext,
  type ForeignProveDefaults,
} from "../../foreign/abi.ts";
import { writeBytesAtomic } from "../../foreign/native-patch-apply.ts";
import { verifyFramelessLeafReplacement } from "../../foreign/native-patch-check.ts";
import {
  MAX_NATIVE_PATCH_MANIFEST_BYTES,
  bytesToHexLower,
  computeArgContractSha256,
  computeExpectedOutputDigest,
  computeExtraContractsSha256,
  formatHexVa,
  hashBinaryBytes,
  hexToBytesStrict,
  parseHexVa,
  parseNativePatchManifestJson,
  readManifestFileBounded,
  validateArgContract,
  type NativePatchSplice,
} from "../../foreign/native-patch-manifest.ts";
import {
  validateClobberAssumption,
  validateStructBounds,
} from "../../foreign/patch-contract.ts";
import { sha256TextHex, type ElfSymbolProvenance } from "../../foreign/subject.ts";
import type { ForeignAbiVerifyContext } from "../../verify/domain.ts";
import { proveEquivOrig } from "./equiv-orig.ts";
import { DEFAULT_QUANTIFIER_CAP, MAX_QUANTIFIER_CAP, PROOF_RECEIPT_SCHEMA, type RoutineSpec, type SpecExpr, type SpecFold, type SpecParam, type SpecResult, type SpecSort } from "./types.ts";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

type Flag = { name: string; value: string | null };

function parseFlags(argv: readonly string[]): Flag[] {
  const flags: Flag[] = [];
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i] as string;
    i += 1;
    if (!arg.startsWith("--")) {
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 0) {
      flags.push({ name: arg.slice(2, eq), value: arg.slice(eq + 1) });
      continue;
    }
    const name = arg.slice(2);
    const next = i < argv.length ? (argv[i] as string) : null;
    if (next !== null && !next.startsWith("--")) {
      flags.push({ name, value: next });
      i += 1;
      continue;
    }
    flags.push({ name, value: null });
  }
  return flags;
}

function flagValue(flags: readonly Flag[], name: string): string | null {
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i] as Flag;
    if (f.name === name) return f.value;
  }
  return null;
}

function flagValues(flags: readonly Flag[], name: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i] as Flag;
    if (f.name === name && f.value !== null) out.push(f.value);
  }
  return out;
}

function parseSignedOffsetStr(raw: string): number | null {
  const s = raw.trim();
  if (s.length === 0) return null;
  let neg = false;
  let body = s;
  if (body.startsWith("-")) {
    neg = true;
    body = body.slice(1);
  } else if (body.startsWith("+")) {
    body = body.slice(1);
  }
  let val: number;
  if (body.startsWith("0x") || body.startsWith("0X")) {
    const hex = body.slice(2);
    if (hex.length === 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
    val = parseInt(hex, 16);
  } else {
    if (!/^\d+$/.test(body)) return null;
    val = Number(body);
  }
  if (!Number.isSafeInteger(val)) return null;
  return neg ? -val : val;
}

function isPureElemStepExpr(e: SpecExpr): boolean {
  switch (e.op) {
    case "elem":
    case "lit":
      return true;
    case "bitnot":
    case "not":
    case "zext":
    case "sext":
    case "trunc":
      return isPureElemStepExpr(e.x);
    case "bin":
      if (e.binOp === "udiv" || e.binOp === "urem" || e.binOp === "sdiv" || e.binOp === "srem") return false;
      return isPureElemStepExpr(e.a) && isPureElemStepExpr(e.b);
    case "cmp":
      return isPureElemStepExpr(e.a) && isPureElemStepExpr(e.b);
    case "and":
    case "or": {
      for (let i = 0; i < e.args.length; i++) {
        if (!isPureElemStepExpr(e.args[i] as SpecExpr)) return false;
      }
      return true;
    }
    case "ite":
      return isPureElemStepExpr(e.cond) && isPureElemStepExpr(e.thenExpr) && isPureElemStepExpr(e.elseExpr);
    default:
      return false;
  }
}

function isAdditiveByteCountFold(f: SpecFold): boolean {
  if (f.elem !== "u8" || f.sort !== "u64") return false;
  if (f.mem === "post" || f.count === null) return false;
  if (f.ptr2 !== undefined && f.ptr2 !== null) return false;
  if (f.init.op !== "lit" || f.init.sort !== "u64" || f.init.value.hi !== 0 || f.init.value.lo !== 0) return false;
  if (f.step.op !== "bin" || f.step.binOp !== "add") return false;
  if (f.step.a.op === "acc") return isPureElemStepExpr(f.step.b);
  if (f.step.b.op === "acc") return isPureElemStepExpr(f.step.a);
  return false;
}

function sameFoldStep(a: SpecFold, b: SpecFold): boolean {
  return JSON.stringify(a.step) === JSON.stringify(b.step) && a.elem === b.elem && a.sort === b.sort;
}

const SYSV_ARG_REGS: readonly string[] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];

function resolveParamRegBinding(
  spec: RoutineSpec,
  hints: ProofHints | null,
  paramName: string,
): { ok: true; reg: string; minusReg: string | null } | { ok: false; message: string } {
  const idx = spec.params.findIndex((p) => p.name === paramName);
  if (idx < 0) return { ok: false, message: `parameter '${paramName}' not found in spec` };
  const p = spec.params[idx] as SpecParam;
  const sort: SpecSort = p.kind === "ptr" ? "u64" : p.sort;
  if (hints !== null) {
    for (let i = 0; i < hints.regBindings.length; i++) {
      const rb = hints.regBindings[i] as (typeof hints.regBindings)[number];
      if (rb.param === paramName) return { ok: true, reg: rb.reg, minusReg: rb.minusReg ?? null };
    }
  }
  if (p.abiReg !== undefined) {
    const sub = subRegForSort(p.abiReg, sort);
    return sub !== null ? { ok: true, reg: sub, minusReg: null } : { ok: true, reg: p.abiReg, minusReg: null };
  }
  if (idx < SYSV_ARG_REGS.length) {
    const base = SYSV_ARG_REGS[idx] as string;
    const sub = subRegForSort(base, sort);
    return sub !== null ? { ok: true, reg: sub, minusReg: null } : { ok: true, reg: base, minusReg: null };
  }
  return { ok: false, message: `parameter '${paramName}' has no x86-64 register binding` };
}

function canonicalArm64RegBase(reg: string): string | null {
  const m = /^[xw]([0-9]|[12][0-9]|30)$/.exec(reg);
  if (m === null) return null;
  return "x" + (m[1] as string);
}

function calleeParamToCallerExpr(
  calleeSpec: RoutineSpec,
  calleeHints: ProofHints | null,
  paramName: string,
  usePreVars: boolean,
  targetArch: CalleeTargetArch = "linux-x86_64",
): { ok: true; expr: SpecExpr } | { ok: false; message: string } {
  const cp = calleeSpec.params.find((p) => p.name === paramName);
  if (cp === undefined) return { ok: false, message: `callee parameter '${paramName}' not found in spec` };
  const bRes = resolveParamRegBindingForTarget(calleeSpec, calleeHints, paramName, targetArch);
  if (!bRes.ok) return bRes;
  if (cp.kind === "float") return { ok: false, message: `callee float parameter '${paramName}' is not yet supported in integer callee binding` };
  if (cp.kind === "int" && cp.sort === "u128") {
    return { ok: false, message: `callee u128 parameter '${paramName}' is not yet supported in integer callee binding` };
  }
  const sort: "u8" | "u16" | "u32" | "u64" = cp.kind === "ptr" ? "u64" : (cp.sort as "u8" | "u16" | "u32" | "u64");
  const isArm64 = targetArch === "linux-aarch64";
  const canonBase = (r: string): string | null => (isArm64 ? canonicalArm64RegBase(r) : canonicalX64RegBase(r));
  if (bRes.minusReg !== null) {
    if (sort !== "u64") {
      return { ok: false, message: `callee parameter '${paramName}' minus_reg requires u64 sort` };
    }
    if (!usePreVars) {
      return {
        ok: true,
        expr: {
          op: "bin",
          binOp: "sub",
          a: { op: "reg", name: bRes.reg, sort: "u64" },
          b: { op: "reg", name: bRes.minusReg, sort: "u64" },
        },
      };
    }
    const base = canonBase(bRes.reg);
    const minusBase = canonBase(bRes.minusReg);
    if (base === null || minusBase === null || base !== bRes.reg || minusBase !== bRes.minusReg) {
      return { ok: false, message: `callee parameter '${paramName}' minus_reg requires 64-bit GPRs` };
    }
    return {
      ok: true,
      expr: {
        op: "bin",
        binOp: "sub",
        a: { op: "var", name: "__pre_" + base },
        b: { op: "var", name: "__pre_" + minusBase },
      },
    };
  }
  if (!usePreVars) {
    return { ok: true, expr: { op: "reg", name: bRes.reg, sort } };
  }
  const base = canonBase(bRes.reg);
  if (base === null) {
    return { ok: false, message: `callee parameter '${paramName}' register '${bRes.reg}' has no 64-bit base` };
  }
  if (isArm64) {
    const validArmReg = bRes.reg === base || (sort !== "u64" && bRes.reg === "w" + base.slice(1));
    if (!validArmReg) {
      return { ok: false, message: `callee parameter '${paramName}' register '${bRes.reg}' is unsupported in pre-call snapshot` };
    }
  } else {
    const expectedSub = subRegForSort(base, sort);
    if (expectedSub !== bRes.reg) {
      return { ok: false, message: `callee parameter '${paramName}' register '${bRes.reg}' is unsupported in pre-call snapshot` };
    }
  }
  const preVar: SpecExpr = { op: "var", name: "__pre_" + base };
  if (sort === "u64") return { ok: true, expr: preVar };
  return { ok: true, expr: { op: "trunc", target: sort, x: preVar } };
}

function substCalleeParamsForCaller(
  expr: SpecExpr,
  calleeSpec: RoutineSpec,
  calleeHints: ProofHints | null,
  usePreVars: boolean,
  targetArch: CalleeTargetArch = "linux-x86_64",
): { ok: true; expr: SpecExpr } | { ok: false; message: string } {
  switch (expr.op) {
    case "lit":
      return { ok: true, expr };
    case "param":
      return calleeParamToCallerExpr(calleeSpec, calleeHints, expr.name, usePreVars, targetArch);
    case "bin": {
      const a = substCalleeParamsForCaller(expr.a, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!a.ok) return a;
      const b = substCalleeParamsForCaller(expr.b, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!b.ok) return b;
      return { ok: true, expr: { op: "bin", binOp: expr.binOp, a: a.expr, b: b.expr } };
    }
    case "bitnot": {
      const x = substCalleeParamsForCaller(expr.x, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "bitnot", x: x.expr } };
    }
    case "zext": {
      const x = substCalleeParamsForCaller(expr.x, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "zext", target: expr.target, x: x.expr } };
    }
    case "sext": {
      const x = substCalleeParamsForCaller(expr.x, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "sext", target: expr.target, x: x.expr } };
    }
    case "trunc": {
      const x = substCalleeParamsForCaller(expr.x, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "trunc", target: expr.target, x: x.expr } };
    }
    case "cmp": {
      const a = substCalleeParamsForCaller(expr.a, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!a.ok) return a;
      const b = substCalleeParamsForCaller(expr.b, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!b.ok) return b;
      return { ok: true, expr: { op: "cmp", cmpOp: expr.cmpOp, a: a.expr, b: b.expr } };
    }
    case "and":
    case "or": {
      const args: SpecExpr[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const sub = substCalleeParamsForCaller(expr.args[i] as SpecExpr, calleeSpec, calleeHints, usePreVars, targetArch);
        if (!sub.ok) return sub;
        args.push(sub.expr);
      }
      return { ok: true, expr: { op: expr.op, args } };
    }
    case "not": {
      const x = substCalleeParamsForCaller(expr.x, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "not", x: x.expr } };
    }
    case "ite": {
      const cond = substCalleeParamsForCaller(expr.cond, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!cond.ok) return cond;
      const thenExpr = substCalleeParamsForCaller(expr.thenExpr, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!thenExpr.ok) return thenExpr;
      const elseExpr = substCalleeParamsForCaller(expr.elseExpr, calleeSpec, calleeHints, usePreVars, targetArch);
      if (!elseExpr.ok) return elseExpr;
      return { ok: true, expr: { op: "ite", cond: cond.expr, thenExpr: thenExpr.expr, elseExpr: elseExpr.expr } };
    }
    default:
      return { ok: false, message: `unsupported expression '${expr.op}' in callee frame_outside bound` };
  }
}

function buildCalleeScalarBoundObligations(
  calleeSpec: RoutineSpec,
  calleeHints: ProofHints | null,
  targetArch: CalleeTargetArch = "linux-x86_64",
): { ok: true; obligations: SpecExpr[] } | { ok: false; code: string; message: string } {
  const obligations: SpecExpr[] = [];
  for (let i = 0; i < calleeSpec.params.length; i++) {
    const cp = calleeSpec.params[i] as SpecParam;
    if (cp.kind !== "int" || (cp.min === null && cp.max === null)) continue;
    const exprRes = calleeParamToCallerExpr(calleeSpec, calleeHints, cp.name, false, targetArch);
    if (!exprRes.ok) return { ok: false, code: "prove-callee-binding-mismatch", message: exprRes.message };
    const regExpr = exprRes.expr;
    if (cp.min !== null) {
      obligations.push({ op: "cmp", cmpOp: "uge", a: regExpr, b: { op: "lit", sort: cp.sort, raw: "", value: cp.min, boolValue: false } });
    }
    if (cp.max !== null) {
      obligations.push({ op: "cmp", cmpOp: "ule", a: regExpr, b: { op: "lit", sort: cp.sort, raw: "", value: cp.max, boolValue: false } });
    }
  }
  return { ok: true, obligations };
}

type ElfCalleeContext = {
  bytes: Uint8Array;
  elf: ParsedForeignElf;
};

type AssumedCalleeReceipt = {
  func_index: number;
  spec_sha256: string;
  hints_sha256: string | null;
};

/**
 * Parse and optionally recursively prove a `--callee` summary for `--target wasm32` / `--target wasm64`.
 *
 * Forms:
 *   - `<funcIdx|export>:<spec>[:<hints>][|<nested-callee>]`  (verified: recursively proved in module)
 *   - `assume:<funcIdx|export>:<spec>[:<hints>]`             (assumed opaque host callee; recorded in receipt)
 */
function recordAssumedCallee(
  sink: AssumedCalleeReceipt[],
  entry: AssumedCalleeReceipt,
): void {
  for (let i = 0; i < sink.length; i++) {
    const cur = sink[i] as AssumedCalleeReceipt;
    if (
      cur.func_index === entry.func_index &&
      cur.spec_sha256 === entry.spec_sha256 &&
      cur.hints_sha256 === entry.hints_sha256
    ) {
      return;
    }
  }
  sink.push(entry);
}

type CalleeReceiptPolicyContext = {
  keyPath: string | null;
  expectedLowering: string;
  expectedIrSchema: string | null;
  expectedAbiId: string | null;
  expectedRodataSha256: string | null;
  callerIsConditional: boolean;
  requireTrustedSolver: boolean;
  crosscheckSolver: boolean;
  fpModel: WasmFpModel;
  ledgerSink: ProofAssumptionEntry[];
  receiptDigestsSink: string[];
};

function exprUsesFp(expr: SpecExpr): boolean {
  switch (expr.op) {
    case "fp_bin":
    case "fp_fma":
    case "fp_un":
    case "fp_cmp":
    case "fp_pred":
    case "fp_cast":
    case "vec4f_lane":
      return true;
    case "bitnot":
    case "not":
    case "zext":
    case "sext":
    case "trunc":
      return exprUsesFp(expr.x);
    case "bin":
    case "cmp":
      return exprUsesFp(expr.a) || exprUsesFp(expr.b);
    case "and":
    case "or":
      return expr.args.some((a) => exprUsesFp(a));
    case "ite":
      return exprUsesFp(expr.cond) || exprUsesFp(expr.thenExpr) || exprUsesFp(expr.elseExpr);
    case "load":
      return exprUsesFp(expr.off);
    case "quant":
      return exprUsesFp(expr.lo) || exprUsesFp(expr.hi) || exprUsesFp(expr.body);
    case "frame_outside":
      return exprUsesFp(expr.off) || exprUsesFp(expr.len);
    case "fold_at":
      return exprUsesFp(expr.index);
    case "vec_broadcast_eq":
      return exprUsesFp(expr.value);
    default:
      return false;
  }
}

function specUsesFp(spec: RoutineSpec): boolean {
  return (
    (spec.fpEnv !== undefined && spec.fpEnv !== null) ||
    spec.params.some((p) => p.kind === "float") ||
    spec.returns.some((r) => r.sort === "f32" || r.sort === "f64" || r.sort === "vec4f") ||
    spec.lets.some((l) => l.sort === "f32" || l.sort === "f64" || l.sort === "vec4f" || exprUsesFp(l.expr)) ||
    spec.requires.some((r) => exprUsesFp(r)) ||
    spec.ensures.some((e) => exprUsesFp(e))
  );
}

/**
 * Returns true if `bytes` contains any PC-relative data/address reference (`ripRelative`,
 * ARM64 `adr`/`adrp`/`ldr_lit`), indirect control flow, or external branch/call escaping
 * `[0, bytes.length)` (or fails to decode cleanly). Position-dependent callees cannot be
 * safely composed via `receipt:` at a different virtual address or inside a different image.
 */
function nativeCalleeIsPositionDependent(bytes: readonly number[], arch: CalleeTargetArch): boolean {
  const dec = arch === "linux-aarch64" ? decodeArm64Leaf(bytes) : decodeReachableX64(bytes);
  if (!dec.ok) return true;
  for (let i = 0; i < dec.insns.length; i++) {
    const ins = dec.insns[i]!;
    if (ins.memAccess.some((m) => m.ripRelative)) return true;
    if (arch === "linux-aarch64") {
      if (
        ins.opName === "adr" ||
        ins.opName === "adrp" ||
        ins.opClass === "adr" ||
        ins.opClass === "ldr_lit" ||
        ins.opName === "br" ||
        ins.opName === "blr" ||
        ins.opName === "bl"
      ) {
        return true;
      }
    } else {
      if (
        ins.opName === "call" ||
        (ins.opName === "jmp" && ins.branchTarget === null)
      ) {
        return true;
      }
    }
    if (ins.branchTarget !== null && (ins.branchTarget < 0 || ins.branchTarget >= bytes.length)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true if `bytes` contains any native floating-point instruction (or fails to decode cleanly),
 * so callers cannot compose an integer-spec callee whose implementation relies on MXCSR/FPCR rounding
 * under a mismatched caller FP environment.
 */
function nativeCalleeUsesFpInsns(bytes: readonly number[], arch: CalleeTargetArch): boolean {
  const dec = arch === "linux-aarch64" ? decodeArm64Leaf(bytes) : decodeReachableX64(bytes);
  if (!dec.ok) return true;
  for (let i = 0; i < dec.insns.length; i++) {
    const ins = dec.insns[i]!;
    if (arch === "linux-aarch64") {
      if (isArm64FpMnemonic(ins.opName)) return true;
    } else {
      if (isX64FpMnemonic(ins.opName)) return true;
    }
  }
  return false;
}

function exprReferencesX64Sp(expr: SpecExpr): boolean {
  switch (expr.op) {
    case "reg":
    case "entry_reg":
      return canonicalX64RegBase(expr.name) === "rsp";
    case "bitnot":
    case "not":
    case "zext":
    case "sext":
    case "trunc":
      return exprReferencesX64Sp(expr.x);
    case "bin":
    case "cmp":
      return exprReferencesX64Sp(expr.a) || exprReferencesX64Sp(expr.b);
    case "and":
    case "or":
      return expr.args.some((a) => exprReferencesX64Sp(a));
    case "ite":
      return exprReferencesX64Sp(expr.cond) || exprReferencesX64Sp(expr.thenExpr) || exprReferencesX64Sp(expr.elseExpr);
    case "load":
      return exprReferencesX64Sp(expr.off);
    case "quant":
      return exprReferencesX64Sp(expr.lo) || exprReferencesX64Sp(expr.hi) || exprReferencesX64Sp(expr.body);
    case "frame_outside":
      return exprReferencesX64Sp(expr.off) || exprReferencesX64Sp(expr.len);
    case "fold_at":
      return exprReferencesX64Sp(expr.index);
    case "vec_broadcast_eq":
      return exprReferencesX64Sp(expr.value);
    default:
      return false;
  }
}

function proveOrAssumeWasmCallee(
  target: "wasm32" | "wasm64",
  moduleBytes: readonly number[],
  callerFuncIndex: number,
  rawArg: string,
  solverChoice: SolverChoice,
  timeoutMs: number,
  depth: number,
  evidenceSink: SolvedQueryRecord[],
  assumedSink: AssumedCalleeReceipt[],
  priorCallees: readonly WasmCalleeSummaryHint[] = [],
  ancestors: ReadonlySet<number> = new Set<number>([callerFuncIndex]),
  receiptPolicy: CalleeReceiptPolicyContext | null = null,
): { ok: true; summary: WasmCalleeSummaryHint } | { ok: false; result: ExperimentalResult } {
  if (depth > MAX_CALLEE_NESTING_DEPTH) {
    return {
      ok: false,
      result: jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-unverified-callee",
          message: `wasm callee verification nesting exceeded max depth ${String(MAX_CALLEE_NESTING_DEPTH)}`,
        }),
      ),
    };
  }
  const isMemory64 = target === "wasm64";
  const fpModel: WasmFpModel = receiptPolicy !== null ? receiptPolicy.fpModel : "refuse";
  const pipeIdx = rawArg.indexOf("|");
  const head = pipeIdx >= 0 ? rawArg.slice(0, pipeIdx) : rawArg;
  const nestedRest = pipeIdx >= 0 ? rawArg.slice(pipeIdx + 1) : null;
  let assumed = false;
  let receiptPath: string | null = null;
  let specBody = head;
  if (head.startsWith("assume:")) {
    assumed = true;
    specBody = head.slice("assume:".length);
    if (nestedRest !== null) {
      return { ok: false, result: usageError("assumed wasm --callee cannot carry nested |<callee> chains") };
    }
  } else if (head.startsWith("receipt:")) {
    specBody = head.slice("receipt:".length);
    if (nestedRest !== null) {
      return { ok: false, result: usageError("receipt wasm --callee cannot carry nested |<callee> chains") };
    }
    const rParts = specBody.split(":");
    if (rParts.length < 3 || rParts.length > 4) {
      return {
        ok: false,
        result: usageError("wasm receipt --callee expects receipt:<funcIdx|export>:<receipt>:<spec>[:<hints>]"),
      };
    }
    receiptPath = rParts[1] as string;
    if (receiptPath.length === 0) {
      return {
        ok: false,
        result: usageError("wasm receipt --callee requires non-empty receipt path"),
      };
    }
    specBody = (rParts[0] as string) + ":" + (rParts[2] as string) + (rParts.length === 4 ? ":" + (rParts[3] as string) : "");
  }
  const parts = specBody.split(":");
  if (parts.length < 2 || parts.length > 3) {
    return {
      ok: false,
      result: usageError("wasm --callee expects [assume:|receipt:<receipt>:][<funcIdx|export>:<spec>[:<hints>]][|<nested-callee>]"),
    };
  }
  const cFuncSelector = parts[0] as string;
  const cSpecPath = parts[1] as string;
  const cHintsPath = parts.length === 3 && (parts[2] as string).length > 0 ? (parts[2] as string) : null;
  if (cFuncSelector.length === 0 || cSpecPath.length === 0) {
    return {
      ok: false,
      result: usageError("wasm --callee expects [assume:]<funcIdx|export>:<spec>[:<hints>]"),
    };
  }

  const dec = decodeWasmModule(moduleBytes, { simd: true, memory64: isMemory64 });
  if (!dec.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-decode-failed", message: dec.message })),
    };
  }
  const resolved = resolveWasmFuncBody(dec.module, cFuncSelector);
  if (!resolved.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: resolved.message })),
    };
  }
  if (resolved.funcIndex === callerFuncIndex || ancestors.has(resolved.funcIndex)) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `wasm callee function ${String(resolved.funcIndex)} cannot recursively call itself via --callee (use recursion_ranking in hints for proved self-recursion)` })),
    };
  }
  const paramTypes: WasmSymType[] = [];
  for (let i = 0; i < resolved.funcType.params.length; i++) {
    const pt = resolved.funcType.params[i] as (typeof resolved.funcType.params)[number];
    const symT = wasmTypeToSym(pt, fpModel);
    if (symT === null) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `wasm callee function ${String(resolved.funcIndex)} has unmodeled param type '${String(pt)}'` })),
      };
    }
    paramTypes.push(symT);
  }
  const resultTypes: WasmSymType[] = [];
  for (let i = 0; i < resolved.funcType.results.length; i++) {
    const rt = resolved.funcType.results[i] as (typeof resolved.funcType.results)[number];
    const symT = wasmTypeToSym(rt, fpModel);
    if (symT === null) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `wasm callee function ${String(resolved.funcIndex)} has unmodeled result type '${String(rt)}'` })),
      };
    }
    resultTypes.push(symT);
  }

  const cSpecFile = readBoundedUtf8(cSpecPath, "wasm callee spec");
  if (!cSpecFile.ok) return { ok: false, result: cSpecFile.result };
  const cSpecSha256 = sha256Utf8(cSpecFile.text);
  const cParsedSpec = parseAndValidateSpec(cSpecFile.text, null);
  if (!cParsedSpec.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: cParsedSpec.code, message: cParsedSpec.message })),
    };
  }

  let cHints: ProofHints | null = null;
  let cHintsSha256: string | null = null;
  if (cHintsPath !== null) {
    const cHintsFile = readBoundedUtf8(cHintsPath, "wasm callee hints");
    if (!cHintsFile.ok) return { ok: false, result: cHintsFile.result };
    cHintsSha256 = sha256Utf8(cHintsFile.text);
    const hRes = parseProofHints(cHintsFile.text, cParsedSpec.spec);
    if (!hRes.ok) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: hRes.code, message: hRes.message })),
      };
    }
    cHints = hRes.hints;
  }

  const localTypes: WasmSymType[] = paramTypes.slice();
  const bindRes = buildWasmBindings(
    cParsedSpec.spec,
    cHints,
    paramTypes.length,
    resultTypes,
    localTypes,
    isMemory64,
  );
  if (!bindRes.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: bindRes.code, message: `wasm callee function ${String(resolved.funcIndex)}: ${bindRes.message}` })),
    };
  }
  if (bindRes.retExprs.size > 0) {
    return {
      ok: false,
      result: jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-unverified-callee",
          message: `wasm callee function ${String(resolved.funcIndex)} cannot use ret_exprs bindings; callee results must bind directly to return slots (ret0..retN)`,
        }),
      ),
    };
  }
  // Finding 4: callee result bindings must refer strictly to return slots (`ret0`..`retN`),
  // never callee/caller locals, and callee param local bindings must stay within `0..paramTypes.length-1`.
  for (const [resName, loc] of bindRes.retBindings.entries()) {
    if (!/^ret[0-9]+$/.test(loc)) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-unverified-callee",
            message: `wasm callee function ${String(resolved.funcIndex)} result '${resName}' binding '${loc}' must reference a return slot (ret0..retN), not a local`,
          }),
        ),
      };
    }
    const rIdx = Number(loc.slice(3));
    if (!Number.isSafeInteger(rIdx) || rIdx < 0 || rIdx >= resultTypes.length) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-unverified-callee",
            message: `wasm callee function ${String(resolved.funcIndex)} result '${resName}' binding '${loc}' is out of range for ${String(resultTypes.length)} result(s)`,
          }),
        ),
      };
    }
  }
  for (const [pName, loc] of bindRes.paramBindings.entries()) {
    if (loc.startsWith("local")) {
      const lIdx = Number(loc.slice(5));
      if (!Number.isSafeInteger(lIdx) || lIdx < 0 || lIdx >= paramTypes.length) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "ERROR",
              code: "prove-unverified-callee",
              message: `wasm callee function ${String(resolved.funcIndex)} param '${pName}' binding '${loc}' exceeds parameter arity ${String(paramTypes.length)}`,
            }),
          ),
        };
      }
    }
  }

  if (assumed) {
    recordAssumedCallee(assumedSink, {
      func_index: resolved.funcIndex,
      spec_sha256: cSpecSha256,
      hints_sha256: cHintsSha256,
    });
  } else if (receiptPath !== null) {
    const expectedLowering = isMemory64 ? "wasm64-v1" : "wasm32-v1";
    const moduleSha = sha256BytesHex(moduleBytes);
    const vRes = verifyCalleeReceiptForComposition({
      receiptPath,
      keyPath: receiptPolicy !== null ? receiptPolicy.keyPath : null,
      expectedTarget: target,
      expectedLowering: receiptPolicy !== null ? receiptPolicy.expectedLowering : expectedLowering,
      expectedIrSchema: null,
      expectedAbiId: null,
      expectedSpecSha256: cSpecSha256,
      expectedHintsSha256: cHintsSha256,
      expectedContractSha256: null,
      expectedRodataSha256: null,
      expectedWasmFuncIndex: resolved.funcIndex,
      expectedCodeSha256: moduleSha,
      callerIsConditional: receiptPolicy !== null ? receiptPolicy.callerIsConditional : false,
      requireTrustedSolver: receiptPolicy !== null ? receiptPolicy.requireTrustedSolver : false,
      crosscheckSolver: receiptPolicy !== null ? receiptPolicy.crosscheckSolver : false,
      expectedFpModel: fpModel,
      calleeSpecUsesFp: specUsesFp(cParsedSpec.spec),
    });
    if (!vRes.ok) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: vRes.code === "prove-conditional-callee-refused" ? "REFUTED" : "ERROR",
            code: vRes.code,
            message: vRes.message,
          }),
        ),
      };
    }
    if (receiptPolicy !== null) {
      for (let i = 0; i < vRes.assumptionLedger.length; i++) {
        receiptPolicy.ledgerSink.push(vRes.assumptionLedger[i] as ProofAssumptionEntry);
      }
      receiptPolicy.receiptDigestsSink.push(vRes.receiptSha256);
    }
    for (let i = 0; i < vRes.assumedCallees.length; i++) {
      recordAssumedCallee(assumedSink, vRes.assumedCallees[i] as AssumedCalleeReceipt);
    }
  } else {
    const nestedByIdx = new Map<number, WasmCalleeSummaryHint>();
    for (let p = 0; p < priorCallees.length; p++) {
      const prior = priorCallees[p] as WasmCalleeSummaryHint;
      // Skip our own prior summary (e.g. a leaf listed both at top-level and again in a later explicit `|` chain);
      // true cycles are rejected above via `ancestors`.
      if (prior.funcIndex === resolved.funcIndex) continue;
      nestedByIdx.set(prior.funcIndex, prior);
    }
    const childAncestors = new Set<number>(ancestors);
    childAncestors.add(resolved.funcIndex);
    if (nestedRest !== null) {
      const sub = proveOrAssumeWasmCallee(
        target,
        moduleBytes,
        resolved.funcIndex,
        nestedRest,
        solverChoice,
        timeoutMs,
        depth + 1,
        evidenceSink,
        assumedSink,
        Array.from(nestedByIdx.values()),
        childAncestors,
        receiptPolicy,
      );
      if (!sub.ok) return sub;
      nestedByIdx.set(sub.summary.funcIndex, sub.summary);
    }
    const nestedCallees: WasmCalleeSummaryHint[] = Array.from(nestedByIdx.values());
    const cHintsWithNested: ProofHints | null =
      nestedCallees.length > 0
        ? cHints !== null
          ? { ...cHints, wasmCalleeSummaries: nestedCallees }
          : {
              schema: "zerolang-proof-hints-v1",
              target,
              regBindings: [],
              retBindings: [],
              invariants: [],
              wasmCalleeSummaries: nestedCallees,
            }
        : cHints;

    const cEmitted = isMemory64
      ? emitWasm64ProofVcs(moduleBytes, String(resolved.funcIndex), cParsedSpec.spec, cHintsWithNested, false, { fpModel })
      : emitWasm32ProofVcs(moduleBytes, String(resolved.funcIndex), cParsedSpec.spec, cHintsWithNested, false, { fpModel });
    if (!cEmitted.ok) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `wasm callee func ${String(resolved.funcIndex)} failed VC emission: ${cEmitted.message}` })),
      };
    }
    if (solverChoice !== "none") {
      const plan = resolveSolverPlan(
        solverChoice,
        false,
        undefined,
        undefined,
        receiptPolicy?.requireTrustedSolver === true,
      );
      if (!plan.ok) {
        return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: plan.code, message: plan.message })) };
      }
      const cBatch = solveVcBatchWithEvidence({
        solver: plan.primary,
        vcs: cEmitted.vcs,
        timeoutMs,
        roleScope: "callee",
        calleeTarget: "func:" + String(resolved.funcIndex),
        evidenceSink,
      });
      if (!cBatch.ok) {
        const failed = cBatch.vcResults[cBatch.vcResults.length - 1];
        const failedName = failed !== undefined ? failed.name : "unknown";
        const failedStatus = failed !== undefined ? failed.result.status : "error";
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "REFUTED",
              code: "prove-unverified-callee",
              message: `wasm callee func ${String(resolved.funcIndex)} failed proof on VC '${failedName}' (${failedStatus})`,
            }),
          ),
        };
      }
    }
  }

  const paramBindingsList: { param: string; loc: string }[] = [];
  bindRes.paramBindings.forEach((loc, param) => {
    paramBindingsList.push({ param, loc });
  });
  const retBindingsList: { result: string; loc: string }[] = [];
  bindRes.retBindings.forEach((loc, result) => {
    retBindingsList.push({ result, loc });
  });

  return {
    ok: true,
    summary: {
      funcIndex: resolved.funcIndex,
      assumed,
      spec: cParsedSpec.spec,
      specSha256: cSpecSha256,
      hintsSha256: cHintsSha256,
      paramTypes,
      resultTypes,
      paramBindings: paramBindingsList,
      retBindings: retBindingsList,
    },
  };
}

/**
 * Recursively prove a callee routine from `--callee` / `--callee-tail` and derive a sound
 * call-site summary strictly from the proved callee's own spec and decoded bytes.
 */
function proveVerifiedCallee(
  callerSpec: RoutineSpec,
  callerHints: ProofHints | null,
  imageBytes: readonly number[],
  callerStart: number,
  rawArg: string,
  tailCall: boolean,
  solverChoice: SolverChoice,
  timeoutMs: number,
  depth: number,
  evidenceSink: SolvedQueryRecord[],
  elfCtx: ElfCalleeContext | null = null,
  calleeTargetArch: CalleeTargetArch = "linux-x86_64",
  ancestors: ReadonlySet<number> = new Set<number>([callerStart]),
  receiptPolicy: CalleeReceiptPolicyContext | null = null,
  priorCallees: readonly { absOffset: number; summary: CalleeSummaryHint; fpEnvDependent: boolean }[] = [],
): { ok: true; summary: CalleeSummaryHint; fpEnvDependent: boolean } | { ok: false; result: ExperimentalResult } {
  if (depth > MAX_CALLEE_NESTING_DEPTH) {
    return {
      ok: false,
      result: jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-unverified-callee",
          message: `callee verification nesting exceeded max depth ${String(MAX_CALLEE_NESTING_DEPTH)}`,
        }),
      ),
    };
  }
  const pipeIdx = rawArg.indexOf("|");
  const head = pipeIdx >= 0 ? rawArg.slice(0, pipeIdx) : rawArg;
  const nestedRest = pipeIdx >= 0 ? rawArg.slice(pipeIdx + 1) : null;
  let receiptPath: string | null = null;
  let headParts: string[];
  if (head.startsWith("receipt:")) {
    if (nestedRest !== null) {
      return { ok: false, result: usageError("receipt --callee cannot carry nested |<callee> chains") };
    }
    const rParts = head.slice("receipt:".length).split(":");
    if (rParts.length < 3 || rParts.length > 5) {
      return {
        ok: false,
        result: usageError("receipt --callee expects receipt:<target>:<receipt>:<spec>[:<hints>[:<contract>]]"),
      };
    }
    receiptPath = rParts[1] as string;
    if (receiptPath.length === 0) {
      return { ok: false, result: usageError("receipt --callee requires non-empty receipt path") };
    }
    headParts = rParts;
  } else {
    headParts = head.split(":");
    if (headParts.length < 3 || headParts.length > 5) {
      return { ok: false, result: usageError("--callee expects <target>:<hex>:<spec>[:<hints>[:<contract>]][|<nested-callee>] or receipt:<target>:<receipt>:<spec>[:<hints>[:<contract>]]") };
    }
  }
  const target = parseSignedOffsetStr(headParts[0] as string);
  if (target === null) {
    return { ok: false, result: usageError(`invalid --callee target offset '${headParts[0] as string}'`) };
  }
  const cHexPath = receiptPath === null ? (headParts[1] as string) : null;
  const cSpecPath = headParts[2] as string;
  const cHintsPath = headParts.length >= 4 && (headParts[3] as string).length > 0 ? (headParts[3] as string) : null;
  const cContractPath = headParts.length === 5 && (headParts[4] as string).length > 0 ? (headParts[4] as string) : null;

  const absCalleeOff = callerStart + target;
  if (absCalleeOff === callerStart || ancestors.has(absCalleeOff)) {
    return {
      ok: false,
      result: jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-unverified-callee",
          message: `native callee at target ${String(target)} (abs 0x${Math.max(0, absCalleeOff).toString(16)}) forms a recursion cycle`,
        }),
      ),
    };
  }

  const cSpecFile = readBoundedUtf8(cSpecPath, "callee spec");
  if (!cSpecFile.ok) return { ok: false, result: cSpecFile.result };
  const cSpecSha256 = sha256Utf8(cSpecFile.text);
  let cContractText: string | null = null;
  let cContractSha256: string | null = null;
  if (cContractPath !== null) {
    const cContractFile = readBoundedUtf8(cContractPath, "callee contract");
    if (!cContractFile.ok) return { ok: false, result: cContractFile.result };
    cContractText = cContractFile.text;
    cContractSha256 = sha256Utf8(cContractFile.text);
  }
  const cParsedSpec = parseAndValidateSpec(cSpecFile.text, cContractText);
  if (!cParsedSpec.ok) {
    return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: cParsedSpec.code, message: cParsedSpec.message })) };
  }

  let cHints: ProofHints | null = null;
  let cHintsSha256: string | null = null;
  if (cHintsPath !== null) {
    const cHintsFile = readBoundedUtf8(cHintsPath, "callee hints");
    if (!cHintsFile.ok) return { ok: false, result: cHintsFile.result };
    cHintsSha256 = sha256Utf8(cHintsFile.text);
    const hRes = parseProofHints(cHintsFile.text, cParsedSpec.spec);
    if (!hRes.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: hRes.code, message: hRes.message })) };
    }
    cHints = hRes.hints;
  }

  const rawFpModel: "refuse" | "opaque-bv" | "ieee" = receiptPolicy !== null ? receiptPolicy.fpModel : "refuse";
  const nativeFpModel: "refuse" | "ieee" = rawFpModel === "ieee" ? "ieee" : "refuse";
  const effectiveNativeFpModel: "refuse" | "ieee" =
    nativeFpModel === "ieee" || specUsesFp(callerSpec) ? "ieee" : "refuse";
  const calleeHasFpSpec = specUsesFp(cParsedSpec.spec);
  const checkCalleeFpCompatibility = (
    usesFp: boolean,
    receiptFpEnv: ProofFpEnvSeal | null = null,
  ): { ok: false; result: ExperimentalResult } | null => {
    if (!usesFp) return null;
    if (effectiveNativeFpModel === "refuse") {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-fp-refused",
            message: `callee at ${String(target)} uses floating-point semantics, which is refused under --fp-model refuse`,
          }),
        ),
      };
    }
    const callerFpEnv = callerSpec.fpEnv ?? defaultFpEnvForTarget(calleeTargetArch);
    const specFpEnv = cParsedSpec.spec.fpEnv ?? defaultFpEnvForTarget(calleeTargetArch);
    const calleeFpEnv = receiptFpEnv ?? specFpEnv;
    if (
      receiptFpEnv !== null &&
      (receiptFpEnv.rounding_mode !== specFpEnv.rounding_mode ||
        receiptFpEnv.flush_to_zero !== specFpEnv.flush_to_zero ||
        receiptFpEnv.denormals_are_zero !== specFpEnv.denormals_are_zero ||
        receiptFpEnv.exceptions_masked !== specFpEnv.exceptions_masked)
    ) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-fp-env-mismatch",
            message: `callee receipt at ${String(target)} sealed FP environment (${receiptFpEnv.rounding_mode}) disagrees with callee spec FP environment (${specFpEnv.rounding_mode})`,
          }),
        ),
      };
    }
    if (
      callerFpEnv.rounding_mode !== calleeFpEnv.rounding_mode ||
      callerFpEnv.flush_to_zero !== calleeFpEnv.flush_to_zero ||
      callerFpEnv.denormals_are_zero !== calleeFpEnv.denormals_are_zero ||
      callerFpEnv.exceptions_masked !== calleeFpEnv.exceptions_masked
    ) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-fp-env-mismatch",
            message: `callee at ${String(target)} FP environment (${calleeFpEnv.rounding_mode}, ftz=${String(calleeFpEnv.flush_to_zero)}, daz=${String(calleeFpEnv.denormals_are_zero)}, masked=${String(calleeFpEnv.exceptions_masked)}) does not match caller FP environment (${callerFpEnv.rounding_mode}, ftz=${String(callerFpEnv.flush_to_zero)}, daz=${String(callerFpEnv.denormals_are_zero)}, masked=${String(callerFpEnv.exceptions_masked)})`,
          }),
        ),
      };
    }
    return null;
  };
  const earlyFpErr = checkCalleeFpCompatibility(calleeHasFpSpec);
  if (earlyFpErr !== null) return earlyFpErr;

  let cBytes: readonly number[];
  let receiptHasFpEnvLedger = false;
  let calleeFpEnvDependent = calleeHasFpSpec;
  let calleeCallerStackWindow: {
    readonly forbiddenPrefixBytes: number;
    readonly windowBytes: number;
    readonly writable: boolean;
  } | null = null;
  const nestedCallees: CalleeSummaryHint[] = [];
  const abi = calleeAbiForTarget(calleeTargetArch);
  const expectedCalleeBindings: ProofResolvedBindings | null =
    calleeTargetArch === "linux-aarch64"
      ? resolveArm64Bindings(cParsedSpec.spec, cHints)
      : resolveX64Bindings(cParsedSpec.spec, cHints);

  if (receiptPath !== null) {
    const expectedLowering = calleeTargetArch === "linux-aarch64" ? "arm64-v1" : "x64-ir-v1";
    const expectedIrSchema = calleeTargetArch === "linux-aarch64" ? null : "zerolang-ir-x64-v1";
    let resolvedNativeSliceOffset = absCalleeOff;
    const vRes = verifyCalleeReceiptForComposition({
      receiptPath,
      keyPath: receiptPolicy !== null ? receiptPolicy.keyPath : null,
      expectedTarget: calleeTargetArch,
      expectedLowering: receiptPolicy !== null ? receiptPolicy.expectedLowering : expectedLowering,
      expectedIrSchema: receiptPolicy !== null ? receiptPolicy.expectedIrSchema : expectedIrSchema,
      expectedAbiId: receiptPolicy !== null ? receiptPolicy.expectedAbiId : null,
      expectedResolvedBindings: expectedCalleeBindings,
      expectedSpecSha256: cSpecSha256,
      expectedHintsSha256: cHintsSha256,
      expectedContractSha256: cContractSha256,
      expectedRodataSha256: receiptPolicy !== null ? receiptPolicy.expectedRodataSha256 : null,
      expectedWasmFuncIndex: null,
      expectedCodeSha256: null,
      resolveNativeLiveBytes: (sliceLength: number) => {
        if (elfCtx !== null) {
          const mapped = resolveElfExecutableRange(elfCtx.bytes, elfCtx.elf, absCalleeOff, sliceLength);
          if (mapped.ok === false) {
            return {
              ok: false,
              code: mapped.code === "elf-reloc-in-slice" ? "elf-reloc-in-slice" : "prove-callee-bytes-mismatch",
              message: `callee target ${String(target)} (va 0x${Math.max(0, absCalleeOff).toString(16)}, ${String(sliceLength)} B): ${mapped.message}`,
            };
          }
          resolvedNativeSliceOffset = mapped.fileOffset;
          return { ok: true, bytes: Array.from(mapped.bytes) };
        }
        if (absCalleeOff < 0 || absCalleeOff + sliceLength > imageBytes.length) {
          return {
            ok: false,
            code: "prove-callee-bytes-mismatch",
            message: `callee target ${String(target)} (abs 0x${absCalleeOff.toString(16)}, ${String(sliceLength)} B) is outside linked image [0, 0x${imageBytes.length.toString(16)})`,
          };
        }
        resolvedNativeSliceOffset = absCalleeOff;
        return { ok: true, bytes: imageBytes.slice(absCalleeOff, absCalleeOff + sliceLength) };
      },
      callerIsConditional: receiptPolicy !== null ? receiptPolicy.callerIsConditional : false,
      requireTrustedSolver: receiptPolicy !== null ? receiptPolicy.requireTrustedSolver : false,
      crosscheckSolver: receiptPolicy !== null ? receiptPolicy.crosscheckSolver : false,
      expectedFpModel: effectiveNativeFpModel,
      calleeSpecUsesFp: calleeHasFpSpec,
    });
    if (!vRes.ok) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: vRes.code === "prove-conditional-callee-refused" ? "REFUTED" : "ERROR",
            code: vRes.code,
            message: vRes.message,
          }),
        ),
      };
    }
    if (vRes.liveBytes === null) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-callee-receipt-invalid", message: "callee receipt did not resolve live bytes" })),
      };
    }
    cBytes = vRes.liveBytes;
    receiptHasFpEnvLedger = vRes.assumptionLedger.some((e) => e.category === "fp_env");
    const receiptFpDependent = vRes.fpEnv !== null && vRes.fpEnv.dependent === true;
    calleeFpEnvDependent =
      calleeHasFpSpec ||
      receiptFpDependent ||
      receiptHasFpEnvLedger ||
      nativeCalleeUsesFpInsns(cBytes, calleeTargetArch);
    const rcptFpErr = checkCalleeFpCompatibility(calleeFpEnvDependent, vRes.fpEnv);
    if (rcptFpErr !== null) return rcptFpErr;
    if (vRes.callerStackWindow !== null && vRes.callerStackWindow.window_bytes > 0) {
      calleeCallerStackWindow = {
        forbiddenPrefixBytes: vRes.callerStackWindow.forbidden_prefix_bytes,
        windowBytes: vRes.callerStackWindow.window_bytes,
        writable: vRes.callerStackWindow.writable,
      };
    }
    // Position-dependent callees (PC-relative data/address refs, indirect jumps, or external calls/branches)
    // depend on their exact enclosing image and virtual address/offset, not just `code_sha256`.
    if (nativeCalleeIsPositionDependent(cBytes, calleeTargetArch)) {
      const expectedImgSha =
        elfCtx !== null ? sha256BytesHex(Array.from(elfCtx.bytes)) : sha256BytesHex(imageBytes);
      let vaddrMismatch = false;
      if (vRes.sealedCodeVa !== null) {
        if (vRes.sealedCodeVa !== absCalleeOff) vaddrMismatch = true;
      } else if (elfCtx !== null) {
        // Derive the executable VA strictly from the authenticated ELF's PT_LOAD program headers
        // for the sealed file slice (never trusting unsealed `elf_symbol.vaddr`), and fail closed
        // when the file slice is ambiguously mapped by multiple executable segments.
        const derivedVa = deriveUniqueElfExecutableVaForSlice(elfCtx.elf, vRes.sliceOffset, vRes.sliceLength);
        if (derivedVa === null || derivedVa !== absCalleeOff) {
          vaddrMismatch = true;
        }
      }
      if (vRes.imageSha256 !== expectedImgSha || vRes.sliceOffset !== resolvedNativeSliceOffset || vaddrMismatch) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "ERROR",
              code: "prove-callee-receipt-address-mismatch",
              message: `position-dependent callee at target ${String(target)} cannot reuse a receipt proved for a different image or virtual address/offset (receipt image=${vRes.imageSha256} off=${String(vRes.sliceOffset)}, live image=${expectedImgSha} off=${String(resolvedNativeSliceOffset)})`,
            }),
          ),
        };
      }
    }
    if (receiptPolicy !== null) {
      for (let i = 0; i < vRes.assumptionLedger.length; i++) {
        receiptPolicy.ledgerSink.push(vRes.assumptionLedger[i] as ProofAssumptionEntry);
      }
      receiptPolicy.receiptDigestsSink.push(vRes.receiptSha256);
    }
  } else {
    const cHexFile = readBoundedUtf8(cHexPath as string, "callee hex");
    if (!cHexFile.ok) return { ok: false, result: cHexFile.result };
    const cParsedHex = parseHexWithGaps(cHexFile.text, cHexPath as string);
    if (!cParsedHex.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "hex-invalid", message: cParsedHex.error })) };
    }
    cBytes = cParsedHex.map.bytes;
    if (nativeCalleeUsesFpInsns(cBytes, calleeTargetArch)) calleeFpEnvDependent = true;
    const liveFpErr = checkCalleeFpCompatibility(calleeFpEnvDependent);
    if (liveFpErr !== null) return liveFpErr;

    if (elfCtx !== null) {
      // ELF call targets are virtual addresses: translate [calleeVa, calleeVa + len) through
      // the PT_LOAD mapping and verify it lies inside a relocation-free executable segment.
      const mapped = resolveElfExecutableRange(elfCtx.bytes, elfCtx.elf, absCalleeOff, cBytes.length);
      if (mapped.ok === false) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "ERROR",
              code: mapped.code === "elf-reloc-in-slice" ? "elf-reloc-in-slice" : "prove-callee-bytes-mismatch",
              message: `callee target ${String(target)} (va 0x${Math.max(0, absCalleeOff).toString(16)}, ${String(cBytes.length)} B): ${mapped.message}`,
            }),
          ),
        };
      }
      for (let b = 0; b < cBytes.length; b++) {
        if (mapped.bytes[b] !== cBytes[b]) {
          return {
            ok: false,
            result: jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "ERROR",
                code: "prove-callee-bytes-mismatch",
                message: `callee bytes at target ${String(target)} (va 0x${absCalleeOff.toString(16)}) disagree with mapped executable ELF bytes at offset +0x${b.toString(16)}`,
              }),
            ),
          };
        }
      }
    } else {
      if (absCalleeOff < 0 || absCalleeOff + cBytes.length > imageBytes.length) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "ERROR",
              code: "prove-callee-bytes-mismatch",
              message: `callee target ${String(target)} (abs 0x${absCalleeOff.toString(16)}, ${String(cBytes.length)} B) is outside linked image [0, 0x${imageBytes.length.toString(16)})`,
            }),
          ),
        };
      }
      for (let b = 0; b < cBytes.length; b++) {
        if (imageBytes[absCalleeOff + b] !== cBytes[b]) {
          return {
            ok: false,
            result: jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "ERROR",
                code: "prove-callee-bytes-mismatch",
                message: `callee bytes at target ${String(target)} disagree with linked image at offset +0x${b.toString(16)}`,
              }),
            ),
          };
        }
      }
    }

    const childAncestors = new Set<number>(ancestors);
    childAncestors.add(absCalleeOff);
    for (let p = 0; p < priorCallees.length; p++) {
      const pr = priorCallees[p]!;
      if (pr.absOffset === absCalleeOff || childAncestors.has(pr.absOffset)) continue;
      nestedCallees.push({ ...pr.summary, target: pr.absOffset - absCalleeOff });
      if (pr.fpEnvDependent) calleeFpEnvDependent = true;
    }
    if (nestedRest !== null) {
      const sub = proveVerifiedCallee(
        cParsedSpec.spec,
        cHints,
        imageBytes,
        absCalleeOff,
        nestedRest,
        false,
        solverChoice,
        timeoutMs,
        depth + 1,
        evidenceSink,
        elfCtx,
        calleeTargetArch,
        childAncestors,
        receiptPolicy,
        priorCallees,
      );
      if (!sub.ok) return sub;
      nestedCallees.push(sub.summary);
      if (sub.fpEnvDependent) calleeFpEnvDependent = true;
    }
    // Re-check FP-environment compatibility now that transitive nested-callee FP dependence is known!
    const transitiveFpErr = checkCalleeFpCompatibility(calleeFpEnvDependent);
    if (transitiveFpErr !== null) return transitiveFpErr;
    const cHintsWithNested: ProofHints | null =
      nestedCallees.length > 0
        ? cHints !== null
          ? { ...cHints, calleeSummaries: nestedCallees }
          : { schema: "zerolang-proof-hints-v1", target: calleeTargetArch, regBindings: [], retBindings: [], invariants: [], calleeSummaries: nestedCallees }
        : cHints;

    const cEmitted =
      calleeTargetArch === "linux-aarch64"
        ? emitArm64ProofVcs(cBytes, cParsedSpec.spec, cHintsWithNested, false, true, [], null, null, effectiveNativeFpModel)
        : emitX64ProofVcs(cBytes, cParsedSpec.spec, cHintsWithNested, false, true, [], null, null, effectiveNativeFpModel);
    if (!cEmitted.ok) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `callee at ${String(target)} failed VC emission: ${cEmitted.message}` })),
      };
    }

    if (solverChoice !== "none") {
      const plan = resolveSolverPlan(
        solverChoice,
        false,
        undefined,
        undefined,
        receiptPolicy?.requireTrustedSolver === true,
      );
      if (!plan.ok) {
        return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: plan.code, message: plan.message })) };
      }
      const cBatch = solveVcBatchWithEvidence({
        solver: plan.primary,
        vcs: cEmitted.vcs,
        timeoutMs,
        roleScope: "callee",
        calleeTarget: String(target),
        evidenceSink,
      });
      if (!cBatch.ok) {
        const failed = cBatch.vcResults[cBatch.vcResults.length - 1];
        const failedName = failed !== undefined ? failed.name : "unknown";
        const failedStatus = failed !== undefined ? failed.result.status : "error";
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "REFUTED",
              code: "prove-unverified-callee",
              message: `callee at ${String(target)} failed proof on VC '${failedName}' (${failedStatus})`,
            }),
          ),
        };
      }
      const condCheck = refuseConditionalCalleeInUnconditionalCaller(
        cBatch.verdict,
        receiptPolicy !== null ? receiptPolicy.callerIsConditional : false,
      );
      if (!condCheck.ok) {
        return {
          ok: false,
          result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "REFUTED", code: condCheck.code, message: condCheck.message })),
        };
      }
    }
  }

  const clobberSet = new Set<string>();
  const cClob = calleeTargetArch === "linux-aarch64" ? collectArm64CalleeClobberRegs(cBytes) : collectCalleeClobberRegs(cBytes);
  if (!cClob.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `callee at ${String(target)} failed decode while collecting clobbers: ${cClob.message}` })),
    };
  }
  for (let i = 0; i < cClob.clobbers.length; i++) clobberSet.add(cClob.clobbers[i] as string);
  let calleeStackBytes = cParsedSpec.spec.stackBytes + cParsedSpec.spec.redZoneBytes;
  for (let i = 0; i < nestedCallees.length; i++) {
    const nc = nestedCallees[i] as CalleeSummaryHint;
    for (let j = 0; j < nc.clobbers.length; j++) clobberSet.add(nc.clobbers[j] as string);
    const ncNeed =
      (nc.tailCall ? 0 : abi.retAddrSlotBytes) +
      (nc.hoare !== undefined ? (nc.stackBytes ?? 0) : Math.max(nc.stackBytes ?? 0, 128));
    if (ncNeed > calleeStackBytes) calleeStackBytes = ncNeed;
  }
  const cDecMem = calleeTargetArch === "linux-aarch64" ? decodeArm64Leaf(cBytes) : decodeReachableX64(cBytes);
  // If a receipt-composed callee contains a call/bl/external tail branch, conservatively add
  // all ABI caller-saved registers so nested callee clobbers are never under-approximated.
  if (receiptPath !== null && cDecMem.ok) {
    const hasNestedCall = cDecMem.insns.some(
      (ins) =>
        ins.opName === "call" ||
        ins.opName === "bl" ||
        ins.opName === "blr" ||
        ((ins.opName === "jmp" || ins.opName === "b") &&
          ins.branchTarget !== null &&
          (ins.branchTarget < 0 || ins.branchTarget >= cBytes.length)),
    );
    if (hasNestedCall) {
      if (calleeTargetArch === "linux-aarch64") {
        const callerSaved = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "flags"];
        for (let i = 0; i < callerSaved.length; i++) clobberSet.add(callerSaved[i] as string);
        for (let v = 0; v < 32; v++) clobberSet.add("v" + String(v));
      } else {
        const callerSaved = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"];
        for (let i = 0; i < callerSaved.length; i++) clobberSet.add(callerSaved[i] as string);
        for (let x = 0; x < 16; x++) clobberSet.add("xmm" + String(x));
      }
    }
  }
  const calleeWritesMem =
    !cDecMem.ok ||
    cDecMem.insns.some((ins) => ins.opName === "push" || ins.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite"));
  const provesMemUnchangedAll = cParsedSpec.spec.ensures.some((e) => e.op === "mem_unchanged_all");
  // When the callee proved `mem_unchanged_all`, `applyCalleeSummary`'s post-call stack-frame
  // axiom already havocs `[sp - minCallBytes, sp)` while preserving `preCallMem` outside it.
  if (!provesMemUnchangedAll && calleeWritesMem) clobberSet.add("mem");
  else if (!provesMemUnchangedAll) clobberSet.add("mem");

  const cFold = cParsedSpec.spec.folds.length === 1 ? (cParsedSpec.spec.folds[0] as SpecFold) : null;
  const callerFold = callerSpec.folds.length === 1 ? (callerSpec.folds[0] as SpecFold) : null;
  const stateFrame = cParsedSpec.spec.ensures.find((e) => e.op === "frame_outside");

  // Path A: Pure scalar/register callee summary (`mem_unchanged_all`, no folds, scalar int params & returns only).
  // Never take Path A or Path B when the callee has a caller-stack window (read-only or writable), since Path C Hoare
  // must record the caller-stack read/write footprint and enforce pointer disjointness against the window.
  const isPureScalarCallee =
    calleeCallerStackWindow === null &&
    cFold === null &&
    provesMemUnchangedAll &&
    cParsedSpec.spec.params.every((p) => p.kind === "int") &&
    cParsedSpec.spec.returns.every((r) => r.sort === "u8" || r.sort === "u32" || r.sort === "u64");

  const isAdditiveFoldCallee =
    calleeCallerStackWindow === null &&
    cFold !== null &&
    callerFold !== null &&
    isAdditiveByteCountFold(cFold) &&
    isAdditiveByteCountFold(callerFold) &&
    sameFoldStep(cFold, callerFold) &&
    (provesMemUnchangedAll || (stateFrame !== undefined && stateFrame.op === "frame_outside"));

  // Path C: General native Hoare summary (Hoare 1969 / Boogie) for memory-writing, non-additive
  // memory-reading, FP, multi-buffer, and general postcondition callees.
  if (!isPureScalarCallee && !isAdditiveFoldCallee) {
    if (calleeTargetArch === "linux-x86_64" && !tailCall && cHints !== null && cHints.retExprs !== undefined) {
      for (let i = 0; i < cHints.retExprs.length; i++) {
        const re = cHints.retExprs[i] as NonNullable<ProofHints["retExprs"]>[number];
        if (exprReferencesX64Sp(re.expr)) {
          return {
            ok: false,
            result: jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "ERROR",
                code: "prove-unverified-callee",
                message: `callee at ${String(target)} ret_expr for '${re.result}' references stack pointer rsp`,
              }),
            ),
          };
        }
      }
    }
    const ptrNames = new Set<string>();
    for (let i = 0; i < cParsedSpec.spec.params.length; i++) {
      const cp = cParsedSpec.spec.params[i] as SpecParam;
      if (cp.kind === "ptr") ptrNames.add(cp.name);
    }
    const hoareDisjointPairs: [string, string][] = [];
    for (let i = 0; i < cParsedSpec.spec.disjointPairs.length; i++) {
      const pair = cParsedSpec.spec.disjointPairs[i] as [string, string];
      if (!ptrNames.has(pair[0]) || !ptrNames.has(pair[1])) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "ERROR",
              code: "prove-callee-binding-mismatch",
              message: `callee memory.disjoint_pairs references uncheckable parameter '${pair[0]}' or '${pair[1]}'`,
            }),
          ),
        };
      }
      hoareDisjointPairs.push([pair[0], pair[1]]);
    }
    return {
      ok: true,
      fpEnvDependent: calleeFpEnvDependent,
      summary: {
        target,
        tailCall,
        clobbers: Array.from(clobberSet),
        requires: [],
        ensures: [],
        stackBytes: calleeStackBytes,
        disjointPairs: hoareDisjointPairs,
        hoare: {
          spec: cParsedSpec.spec,
          hints: cHints,
          callerStackWindow: calleeCallerStackWindow,
          fpEnvDependent: calleeFpEnvDependent,
          fpEnv: calleeFpEnvDependent ? (cParsedSpec.spec.fpEnv ?? defaultFpEnvForTarget(calleeTargetArch)) : null,
        },
      },
    };
  }

  const implicitParams: CalleeImplicitParam[] = [];
  for (let i = 0; i < cParsedSpec.spec.params.length; i++) {
    const cp = cParsedSpec.spec.params[i] as SpecParam;
    const bRes = resolveParamRegBindingForTarget(cParsedSpec.spec, cHints, cp.name, calleeTargetArch);
    if (!bRes.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-callee-binding-mismatch", message: bRes.message })) };
    }
    if (cp.kind === "int") {
      implicitParams.push({ kind: "int", reg: bRes.reg, minusReg: bRes.minusReg, sort: cp.sort, min: cp.min, max: cp.max });
    } else if (cp.kind === "ptr") {
      let spanReg: string | null = null;
      let spanMinusReg: string | null = null;
      let spanSort: SpecSort | null = null;
      if (cp.spanParam !== null) {
        const spObj = cParsedSpec.spec.params.find((x) => x.name === cp.spanParam) ?? null;
        const spBind = resolveParamRegBindingForTarget(cParsedSpec.spec, cHints, cp.spanParam, calleeTargetArch);
        if (!spBind.ok || spObj === null || spObj.kind !== "int") {
          return {
            ok: false,
            result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-callee-binding-mismatch", message: `callee pointer '${cp.name}' span param '${cp.spanParam}' has no valid register binding` })),
          };
        }
        spanReg = spBind.reg;
        spanMinusReg = spBind.minusReg;
        spanSort = spObj.sort;
      }
      if (spanReg === null && cp.fixedSpan === null) {
        return {
          ok: false,
          result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-callee-binding-mismatch", message: `callee pointer '${cp.name}' has no statically checkable span` })),
        };
      }
      implicitParams.push({
        kind: "ptr",
        name: cp.name,
        reg: bRes.reg,
        access: cp.access,
        nullable: cp.nullable,
        align: cp.align ?? 1,
        spanReg,
        spanMinusReg,
        spanSort,
        fixedSpan: cp.fixedSpan,
      });
    }
  }

  // Validate callee declared `memory.disjoint_pairs` so every pair is enforced at caller call sites.
  const calleePtrNames = new Set<string>();
  for (let i = 0; i < implicitParams.length; i++) {
    const ip = implicitParams[i]!;
    if (ip.kind === "ptr" && ip.name !== undefined) calleePtrNames.add(ip.name);
  }
  const calleeDisjointPairs: [string, string][] = [];
  for (let i = 0; i < cParsedSpec.spec.disjointPairs.length; i++) {
    const pair = cParsedSpec.spec.disjointPairs[i] as [string, string];
    if (!calleePtrNames.has(pair[0]) || !calleePtrNames.has(pair[1])) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-callee-binding-mismatch",
            message: `callee memory.disjoint_pairs references uncheckable parameter '${pair[0]}' or '${pair[1]}'`,
          }),
        ),
      };
    }
    calleeDisjointPairs.push([pair[0], pair[1]]);
  }

  if (isPureScalarCallee) {
    const scalarRequires: SpecExpr[] = [];
    const scalarEnsures: SpecExpr[] = [];
    const scalarClaimed: SpecExpr[] = [{ op: "mem_unchanged_all" }];
    const scalarExpectedBindings: CalleeExpectedInputBinding[] = [];
    for (let i = 0; i < cParsedSpec.spec.params.length; i++) {
      const cp = cParsedSpec.spec.params[i] as SpecParam;
      const b = resolveParamRegBindingForTarget(cParsedSpec.spec, cHints, cp.name, calleeTargetArch);
      if (!b.ok) {
        return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-callee-binding-mismatch", message: b.message })) };
      }
      scalarExpectedBindings.push({ calleeParam: cp.name, expectedReg: b.reg, expectedMinusReg: b.minusReg });
    }
    for (let i = 0; i < cParsedSpec.spec.requires.length; i++) {
      const liftedReq = liftPureScalarCalleeExprToCaller(
        cParsedSpec.spec.requires[i] as SpecExpr,
        cParsedSpec.spec,
        cHints,
        calleeTargetArch,
        "pre",
      );
      if (liftedReq === null) {
        return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `callee at ${String(target)} has unsupported scalar requires[${String(i)}]` })) };
      }
      scalarRequires.push(liftedReq);
    }
    const scalarBoundsRes = buildCalleeScalarBoundObligations(cParsedSpec.spec, cHints, calleeTargetArch);
    if (!scalarBoundsRes.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: scalarBoundsRes.code, message: scalarBoundsRes.message })) };
    }
    for (let i = 0; i < scalarBoundsRes.obligations.length; i++) {
      scalarRequires.push(scalarBoundsRes.obligations[i] as SpecExpr);
    }
    for (let i = 0; i < cParsedSpec.spec.ensures.length; i++) {
      const en = cParsedSpec.spec.ensures[i] as SpecExpr;
      if (en.op === "mem_unchanged_all") continue;
      const liftedEns = liftPureScalarCalleeExprToCaller(en, cParsedSpec.spec, cHints, calleeTargetArch, "post");
      if (liftedEns === null) {
        return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `callee at ${String(target)} has unsupported scalar ensures[${String(i)}]` })) };
      }
      scalarEnsures.push(liftedEns);
      scalarClaimed.push(liftedEns);
    }
    const entailScalar =
      calleeTargetArch === "linux-aarch64"
        ? emitArm64CalleeSummaryEntailmentVcs(
            cParsedSpec.spec,
            cHints,
            callerSpec,
            callerHints,
            scalarExpectedBindings,
            scalarClaimed,
            scalarRequires,
          )
        : emitCalleeSummaryEntailmentVcs(
            cParsedSpec.spec,
            cHints,
            callerSpec,
            callerHints,
            scalarExpectedBindings,
            scalarClaimed,
            scalarRequires,
          );
    if (!entailScalar.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: entailScalar.code, message: entailScalar.message })) };
    }
    if (solverChoice !== "none") {
      const plan = resolveSolverPlan(
        solverChoice,
        false,
        undefined,
        undefined,
        receiptPolicy?.requireTrustedSolver === true,
      );
      if (!plan.ok) {
        return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: plan.code, message: plan.message })) };
      }
      const eBatch = solveVcBatchWithEvidence({
        solver: plan.primary,
        vcs: entailScalar.vcs,
        timeoutMs,
        roleScope: "callee_entailment",
        calleeTarget: String(target),
        evidenceSink,
      });
      if (!eBatch.ok) {
        const failed = eBatch.vcResults[eBatch.vcResults.length - 1];
        const failedName = failed !== undefined ? failed.name : "unknown";
        const failedStatus = failed !== undefined ? failed.result.status : "error";
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "REFUTED",
              code: "prove-callee-summary-unentailed",
              message: `callee at ${String(target)} failed summary entailment VC '${failedName}' (${failedStatus})`,
            }),
          ),
        };
      }
    }
    return {
      ok: true,
      fpEnvDependent: calleeFpEnvDependent,
      summary: {
        target,
        tailCall,
        clobbers: Array.from(clobberSet),
        requires: scalarRequires,
        ensures: scalarEnsures,
        stackBytes: calleeStackBytes,
        implicitParams,
        disjointPairs: calleeDisjointPairs,
      },
    };
  }

  if (
    cFold === null ||
    callerFold === null ||
    !isAdditiveByteCountFold(cFold) ||
    !isAdditiveByteCountFold(callerFold) ||
    !sameFoldStep(cFold, callerFold)
  ) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `callee at ${String(target)} has no compatible proved fold summary for caller` })),
    };
  }

  const pName = callerFold.ptr;
  const lenName = callerFold.count as string;
  const cCountName = cFold.count as string;
  const fName = callerFold.name;
  const ptrArgReg: SpecExpr = { op: "reg", name: abi.ptrReg, sort: "u64" };
  const lenArgReg: SpecExpr = { op: "reg", name: abi.lenReg, sort: "u64" };
  const pExpr: SpecExpr = { op: "param", name: pName };
  const lenExpr: SpecExpr = { op: "param", name: lenName };
  const offExpr: SpecExpr = { op: "bin", binOp: "sub", a: ptrArgReg, b: pExpr };
  const preOffExpr: SpecExpr = { op: "bin", binOp: "sub", a: { op: "var", name: "__pre_" + abi.ptrReg }, b: pExpr };

  const requires: SpecExpr[] = [
    { op: "cmp", cmpOp: "uge", a: ptrArgReg, b: pExpr },
    { op: "cmp", cmpOp: "ule", a: lenArgReg, b: lenExpr },
    { op: "cmp", cmpOp: "eq", a: { op: "bin", binOp: "add", a: offExpr, b: lenArgReg }, b: lenExpr },
    {
      op: "quant",
      quant: "forall",
      varName: "__slice_i",
      lo: offExpr,
      hi: lenExpr,
      body: {
        op: "cmp",
        cmpOp: "eq",
        a: { op: "load", width: 1, mem: "post", ptr: pName, off: { op: "var", name: "__slice_i" } },
        b: { op: "load", width: 1, mem: "pre", ptr: pName, off: { op: "var", name: "__slice_i" } },
      },
    },
  ];

  const expectedInputBindings: CalleeExpectedInputBinding[] = [
    { calleeParam: cFold.ptr, expectedReg: abi.ptrReg, expectedMinusReg: null },
    { calleeParam: cCountName, expectedReg: abi.lenReg, expectedMinusReg: null },
  ];

  // Hoare 1969 / Dafny: EVERY callee spec.requires[i] MUST be discharged at the caller site (fail closed if unliftable).
  for (let i = 0; i < cParsedSpec.spec.requires.length; i++) {
    const rq = cParsedSpec.spec.requires[i] as SpecExpr;
    const liftedRq = substCalleeParamsForCaller(rq, cParsedSpec.spec, cHints, false, calleeTargetArch);
    if (!liftedRq.ok) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-unverified-callee",
            message: `callee at ${String(target)} has unliftable requires[${String(i)}]: ${liftedRq.message}`,
          }),
        ),
      };
    }
    requires.push(liftedRq.expr);
  }

  const scalarBoundsRes = buildCalleeScalarBoundObligations(cParsedSpec.spec, cHints, calleeTargetArch);
  if (!scalarBoundsRes.ok) {
    return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: scalarBoundsRes.code, message: scalarBoundsRes.message })) };
  }
  for (let i = 0; i < scalarBoundsRes.obligations.length; i++) {
    requires.push(scalarBoundsRes.obligations[i] as SpecExpr);
  }

  const ensures: SpecExpr[] = [];
  const claimedCalleeEnsures: SpecExpr[] = [];
  if (provesMemUnchangedAll) {
    claimedCalleeEnsures.push({ op: "mem_unchanged_all" });
    claimedCalleeEnsures.push({
      op: "cmp",
      cmpOp: "eq",
      a: { op: "reg", name: abi.retReg, sort: "u64" },
      b: { op: "fold_at", name: cFold.name, index: { op: "param", name: cCountName } },
    });
    ensures.push({
      op: "cmp",
      cmpOp: "eq",
      a: { op: "reg", name: abi.retReg, sort: "u64" },
      b: {
        op: "bin",
        binOp: "sub",
        a: { op: "fold_at", name: fName, index: lenExpr },
        b: { op: "fold_at", name: fName, index: preOffExpr },
      },
    });
  } else if (stateFrame !== undefined && stateFrame.op === "frame_outside") {
    const stPtr = stateFrame.ptr;
    const callerStBind = resolveParamRegBindingForTarget(callerSpec, callerHints, stPtr, calleeTargetArch);
    if (!callerStBind.ok || callerStBind.minusReg !== null) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-callee-binding-mismatch",
            message: callerStBind.ok ? `state pointer '${stPtr}' cannot use minus_reg` : callerStBind.message,
          }),
        ),
      };
    }
    const offPreRes = substCalleeParamsForCaller(stateFrame.off, cParsedSpec.spec, cHints, false, calleeTargetArch);
    const lenPreRes = substCalleeParamsForCaller(stateFrame.len, cParsedSpec.spec, cHints, false, calleeTargetArch);
    const offPostRes = substCalleeParamsForCaller(stateFrame.off, cParsedSpec.spec, cHints, true, calleeTargetArch);
    const lenPostRes = substCalleeParamsForCaller(stateFrame.len, cParsedSpec.spec, cHints, true, calleeTargetArch);
    if (!offPreRes.ok || !lenPreRes.ok || !offPostRes.ok || !lenPostRes.ok) {
      const msg = !offPreRes.ok ? offPreRes.message : !lenPreRes.ok ? lenPreRes.message : !offPostRes.ok ? offPostRes.message : (lenPostRes as { ok: false; message: string }).message;
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: msg })),
      };
    }
    expectedInputBindings.push({ calleeParam: stPtr, expectedReg: callerStBind.reg, expectedMinusReg: null });
    const calleePreLoad: SpecExpr = { op: "load", width: 8, mem: "pre", ptr: stPtr, off: stateFrame.off };
    const calleeCurLoad: SpecExpr = { op: "load", width: 8, mem: "post", ptr: stPtr, off: stateFrame.off };
    claimedCalleeEnsures.push(stateFrame);
    claimedCalleeEnsures.push({
      op: "cmp",
      cmpOp: "eq",
      a: calleeCurLoad,
      b: { op: "bin", binOp: "add", a: calleePreLoad, b: { op: "fold_at", name: cFold.name, index: { op: "param", name: cCountName } } },
    });
    const callerStateFramePre: SpecExpr = { op: "frame_outside", ptr: stPtr, off: offPreRes.expr, len: lenPreRes.expr };
    const callerStateFramePost: SpecExpr = { op: "frame_outside", ptr: stPtr, off: offPostRes.expr, len: lenPostRes.expr };
    const preLoadReq: SpecExpr = { op: "load", width: 8, mem: "pre", ptr: stPtr, off: offPreRes.expr };
    const curLoadReq: SpecExpr = { op: "load", width: 8, mem: "post", ptr: stPtr, off: offPreRes.expr };
    const preLoadEns: SpecExpr = { op: "load", width: 8, mem: "pre", ptr: stPtr, off: offPostRes.expr };
    const curLoadEns: SpecExpr = { op: "load", width: 8, mem: "post", ptr: stPtr, off: offPostRes.expr };
    requires.push({ op: "cmp", cmpOp: "eq", a: { op: "reg", name: callerStBind.reg, sort: "u64" }, b: { op: "param", name: stPtr } });
    requires.push(callerStateFramePre);
    requires.push({
      op: "cmp",
      cmpOp: "eq",
      a: curLoadReq,
      b: { op: "bin", binOp: "add", a: preLoadReq, b: { op: "fold_at", name: fName, index: offExpr } },
    });
    ensures.push(callerStateFramePost);
    ensures.push({
      op: "cmp",
      cmpOp: "eq",
      a: curLoadEns,
      b: { op: "bin", binOp: "add", a: preLoadEns, b: { op: "fold_at", name: fName, index: lenExpr } },
    });
  } else {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `callee at ${String(target)} has unsupported postcondition shape` })),
    };
  }

  const entail =
    calleeTargetArch === "linux-aarch64"
      ? emitArm64CalleeSummaryEntailmentVcs(
          cParsedSpec.spec,
          cHints,
          callerSpec,
          callerHints,
          expectedInputBindings,
          claimedCalleeEnsures,
          requires,
        )
      : emitCalleeSummaryEntailmentVcs(
          cParsedSpec.spec,
          cHints,
          callerSpec,
          callerHints,
          expectedInputBindings,
          claimedCalleeEnsures,
          requires,
        );
  if (!entail.ok) {
    return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: entail.code, message: entail.message })) };
  }
  if (solverChoice !== "none") {
    const plan = resolveSolverPlan(
      solverChoice,
      false,
      undefined,
      undefined,
      receiptPolicy?.requireTrustedSolver === true,
    );
    if (!plan.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: plan.code, message: plan.message })) };
    }
    const eBatch = solveVcBatchWithEvidence({
      solver: plan.primary,
      vcs: entail.vcs,
      timeoutMs,
      roleScope: "callee_entailment",
      calleeTarget: String(target),
      evidenceSink,
    });
    if (!eBatch.ok) {
      const failed = eBatch.vcResults[eBatch.vcResults.length - 1];
      const failedName = failed !== undefined ? failed.name : "unknown";
      const failedStatus = failed !== undefined ? failed.result.status : "error";
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "REFUTED",
            code: "prove-callee-summary-unentailed",
            message: `callee at ${String(target)} failed summary entailment VC '${failedName}' (${failedStatus})`,
          }),
        ),
      };
    }
  }

  return {
    ok: true,
    fpEnvDependent: calleeFpEnvDependent,
    summary: {
      target,
      tailCall,
      clobbers: Array.from(clobberSet),
      requires,
      ensures,
      stackBytes: calleeStackBytes,
      implicitParams,
      disjointPairs: calleeDisjointPairs,
    },
  };
}

function usageError(message: string): ExperimentalResult {
  return {
    status: EXIT_USAGE,
    report: null,
    json: null,
    text: null,
    error: JSON.stringify({ ok: false, code: "usage", message }),
  };
}

function jsonOut(status: number, json: string): ExperimentalResult {
  return { status, report: null, json, text: null, error: "" };
}

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

function readBoundedUtf8(path: string, label: string): { ok: true; text: string } | { ok: false; result: ExperimentalResult } {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return {
          ok: false,
          result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} path refuses symbolic links: ${path}` })),
        };
      }
    } catch {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-found", message: `${label} file not found: ${path}` })),
      };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    let isSym = msg.indexOf("ELOOP") >= 0 || msg.toLowerCase().indexOf("symbolic link") >= 0;
    if (!isSym) {
      try {
        isSym = lstatSync(path).isSymbolicLink();
      } catch {
        isSym = false;
      }
    }
    const code = isSym ? "file-symlink-refused" : msg.indexOf("ENOENT") >= 0 ? "file-not-found" : "file-unreadable";
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code, message: `${label} file unreadable: ${path}` })),
    };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-regular", message: `${label} path is not a regular file: ${path}` })),
      };
    }
    if (st.size > MAX_JSON_CHARS) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })),
      };
    }
    const limit = MAX_JSON_CHARS + 1;
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < 65536 ? remaining : 65536;
      const chunk = Buffer.alloc(want);
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      chunks.push(n === want ? chunk : chunk.subarray(0, n));
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })),
      };
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} file unreadable: ${path}` })),
    };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
}

function readBoundedContractUtf8(
  contractPath: string,
  targetHint?: string | null,
): { ok: true; text: string } | { ok: false; result: ExperimentalResult } {
  const v3Ctx = resolveV3BundleContext(contractPath);
  if (v3Ctx !== null) {
    const res = readBundleContractJson(contractPath, targetHint);
    if (!res.ok) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-read-error", message: res.message })),
      };
    }
    return { ok: true, text: canonicalJsonValue(res.value) };
  }
  const raw = readBoundedUtf8(contractPath, "contract");
  if (!raw.ok) return raw;
  const parsed = parseJson(raw.text);
  if (parsed.ok && parsed.value.kind === "obj") {
    const schemaIdx = parsed.value.keys.indexOf("schema");
    const schemaVal = schemaIdx >= 0 ? parsed.value.values[schemaIdx] : undefined;
    if (schemaVal !== undefined && schemaVal.kind === "str" && schemaVal.value === "zerolang-manifest-v3") {
      const res = readBundleContractJson(contractPath, targetHint);
      if (!res.ok) {
        return {
          ok: false,
          result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-read-error", message: res.message })),
        };
      }
      return { ok: true, text: canonicalJsonValue(res.value) };
    }
  }
  return raw;
}

function parseMaxIters(raw: string | null): { ok: true; value: number } | { ok: false; result: ExperimentalResult } {
  if (raw === null) return { ok: true, value: DEFAULT_QUANTIFIER_CAP };
  if (!/^[0-9]+$/.test(raw)) {
    return { ok: false, result: usageError(`--max-iters must be a positive integer, got '${raw}'`) };
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_QUANTIFIER_CAP) {
    return { ok: false, result: usageError(`--max-iters must be in [1, ${String(MAX_QUANTIFIER_CAP)}]`) };
  }
  return { ok: true, value: n };
}

function parseOptionalTargetFlag(
  flags: readonly Flag[],
): { ok: true; target: ProofTarget | null } | { ok: false; result: ExperimentalResult } {
  const raw = flagValue(flags, "target");
  if (raw === null) return { ok: true, target: null };
  if (isProofTarget(raw)) {
    return { ok: true, target: raw };
  }
  return {
    ok: false,
    result: usageError(
      "--target must be 'linux-x86_64', 'linux-aarch64', 'wasm32', 'wasm64', 'wasm32-threads', or 'wasm64-threads'",
    ),
  };
}

function loadSpecFromFlags(
  flags: readonly Flag[],
):
  | {
      ok: true;
      spec: ReturnType<typeof parseAndValidateSpec> & { ok: true };
      specText: string;
      contractText: string | null;
      contractResultCount: number | null;
      target: ProofTarget | null;
    }
  | { ok: false; result: ExperimentalResult } {
  const targetRes = parseOptionalTargetFlag(flags);
  if (!targetRes.ok) return targetRes;

  const specPath = flagValue(flags, "spec");
  if (specPath === null || specPath.length === 0) {
    return { ok: false, result: usageError("missing required --spec <path>") };
  }
  const specFile = readBoundedUtf8(specPath, "spec");
  if (!specFile.ok) return specFile;

  const contractPath = flagValue(flags, "contract");
  let contractText: string | null = null;
  if (contractPath !== null && contractPath.length > 0) {
    const cFile = readBoundedContractUtf8(contractPath, targetRes.target);
    if (!cFile.ok) return cFile;
    contractText = cFile.text;
  }

  let isWasmContract = false;
  let wasmContractTarget: string | null = null;
  let wasmContractResultCount: number | null = null;
  if (contractText !== null) {
    const cj = parseJson(contractText);
    const co = cj.ok ? asObj(cj.value) : null;
    if (cj.ok && co !== null && asString(objGet(co, "schema")) === "zerolang-wasm-contract-v1") {
      const wValid = validateWasmContract(cj.value);
      if (!wValid.ok) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              code: "contract-invalid",
              message: wValid.errors.map((e) => (e.path.length > 0 ? `${e.path}: ${e.message}` : e.message)).join("; "),
            }),
          ),
        };
      }
      isWasmContract = true;
      wasmContractTarget = wValid.value.target;
      wasmContractResultCount = wValid.value.abi.results.length;
    }
  }
  const parsed = parseAndValidateSpec(specFile.text, isWasmContract ? null : contractText);
  if (!parsed.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsed.code, message: parsed.message })),
    };
  }
  if (wasmContractResultCount !== null && parsed.spec.returns.length < wasmContractResultCount) {
    return {
      ok: false,
      result: jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          code: "spec-contract-return-mismatch",
          message: `spec declares ${String(parsed.spec.returns.length)} return(s), fewer than Wasm contract abi.results (${String(wasmContractResultCount)})`,
        }),
      ),
    };
  }
  if (contractText !== null && targetRes.target !== null) {
    if (wasmContractTarget !== null) {
      const isContractThreads = wasmContractTarget.endsWith("-threads");
      const targetOk =
        (targetRes.target === "wasm32" && wasmContractTarget.startsWith("wasm32-") && !isContractThreads) ||
        (targetRes.target === "wasm32-threads" && wasmContractTarget.startsWith("wasm32-") && isContractThreads) ||
        (targetRes.target === "wasm64" && wasmContractTarget.startsWith("wasm64-") && !isContractThreads) ||
        (targetRes.target === "wasm64-threads" && wasmContractTarget.startsWith("wasm64-") && isContractThreads);
      if (!targetOk) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              code: "spec-target-mismatch",
              message: `contract target '${wasmContractTarget}' does not match --target '${targetRes.target}'`,
            }),
          ),
        };
      }
    } else {
      const cJson = parseJson(contractText);
      if (cJson.ok) {
        const cValid = validateContract(cJson.value);
        if (cValid.ok && cValid.value.target !== targetRes.target) {
          return {
            ok: false,
            result: jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                code: "spec-target-mismatch",
                message: `contract target '${cValid.value.target}' does not match --target '${targetRes.target}'`,
              }),
            ),
          };
        }
      }
    }
  }
  return {
    ok: true,
    spec: parsed,
    specText: specFile.text,
    contractText,
    contractResultCount: wasmContractResultCount,
    target: targetRes.target,
  };
}

function runSpecCheck(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;
  const sp = loaded.spec.spec;
  const spSecrets = sp.secrets ?? null;
  let declassifiedCount = 0;
  if (spSecrets !== null) {
    for (let i = 0; i < spSecrets.returns.length; i++) {
      if ((spSecrets.returns[i] as (typeof spSecrets.returns)[number]).classification === "declassified") {
        declassifiedCount += 1;
      }
    }
    for (let i = 0; i < spSecrets.outputs.length; i++) {
      if ((spSecrets.outputs[i] as (typeof spSecrets.outputs)[number]).classification === "declassified") {
        declassifiedCount += 1;
      }
    }
  }
  const payload: Record<string, string | number | boolean | null> = {
    ok: true,
    code: "ok",
    schema: sp.schema,
    contractId: sp.contractId,
    params: sp.params.length,
    returns: sp.returns.length,
    lets: sp.lets.length,
    folds: sp.folds.length,
    requires: sp.requires.length,
    ensures: sp.ensures.length,
    stackBytes: sp.stackBytes,
    redZoneBytes: sp.redZoneBytes,
    has_secrets: spSecrets !== null,
    secret_params: spSecrets !== null ? spSecrets.params.length : 0,
    declassified_count: declassifiedCount,
    erase_memory_spans: spSecrets !== null ? spSecrets.erase.memory.length : 0,
  };
  /* `target` appears only when the caller named one, so receipts for the default target keep the
   * shape they had before the flag existed. */
  if (loaded.target !== null) payload.target = loaded.target;
  return jsonOut(EXIT_OK, JSON.stringify(payload));
}

function runSpecFmt(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;
  const hintsPath = flagValue(flags, "hints");
  if (flags.some((f) => f.name === "compact")) {
    if (hintsPath !== null) {
      return usageError("spec-fmt --compact cannot be combined with --hints");
    }
    const comp = formatCompactSpecJson(loaded.specText, loaded.spec.spec);
    if (!comp.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: comp.code, message: comp.message }));
    }
    return {
      status: EXIT_OK,
      report: null,
      json: null,
      text: comp.json,
      error: "",
    };
  }
  let parsedHints: ProofHints | null = null;
  if (hintsPath !== null) {
    const hFile = readBoundedUtf8(hintsPath, "hints");
    if (!hFile.ok) return hFile.result;
    const hRes = parseProofHints(hFile.text, loaded.spec.spec);
    if (!hRes.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: hRes.code, message: hRes.message }));
    }
    parsedHints = hRes.hints;
  }
  return {
    status: EXIT_OK,
    report: null,
    json: null,
    text: formatSpecInfix(loaded.spec.spec, parsedHints),
    error: "",
  };
}

function runSpecParse(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const exprStr = flagValue(flags, "expr");
  const specPath = flagValue(flags, "spec") ?? flagValue(flags, "input");

  if (exprStr !== null && specPath !== null) {
    return usageError("spec-parse accepts either --expr <text> or --spec <path>, not both");
  }
  if (exprStr !== null) {
    const res = parseCompactExpr(exprStr);
    if (!res.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: res.code, message: res.message }));
    }
    return {
      status: EXIT_OK,
      report: null,
      json: null,
      text: specExprToCanonicalJson(res.expr),
      error: "",
    };
  }
  if (specPath === null || specPath.length === 0) {
    return usageError("spec-parse requires --spec <path> (or --expr <text>)");
  }

  const specFile = readBoundedUtf8(specPath, "spec");
  if (!specFile.ok) return specFile.result;

  const contractPath = flagValue(flags, "contract");
  let contractText: string | null = null;
  const contractParamNames: string[] = [];
  if (contractPath !== null && contractPath.length > 0) {
    const cFile = readBoundedContractUtf8(contractPath, flagValue(flags, "target"));
    if (!cFile.ok) return cFile.result;
    contractText = cFile.text;
    const cj = parseJson(cFile.text);
    if (cj.ok) {
      const cv = validateContract(cj.value);
      if (cv.ok) {
        for (let i = 0; i < cv.value.abi.params.length; i++) {
          contractParamNames.push(cv.value.abi.params[i]!.name);
        }
      }
    }
  }

  const expanded = parseCompactSpecJson(specFile.text, contractParamNames);
  if (!expanded.ok) {
    return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: expanded.code, message: expanded.message }));
  }
  const validated = parseAndValidateSpec(expanded.json, contractText);
  if (!validated.ok) {
    return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: validated.code, message: validated.message }));
  }
  return {
    status: EXIT_OK,
    report: null,
    json: null,
    text: expanded.json,
    error: "",
  };
}

function runSpecEval(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;

  const casesPath = flagValue(flags, "cases");
  if (casesPath === null || casesPath.length === 0) {
    return usageError("missing required --cases <path>");
  }
  const maxRes = parseMaxIters(flagValue(flags, "max-iters"));
  if (!maxRes.ok) return maxRes.result;

  const casesFile = readBoundedUtf8(casesPath, "cases");
  if (!casesFile.ok) return casesFile.result;

  const report = evaluateCasesJson(loaded.spec.spec, casesFile.text, maxRes.value);
  const out = loaded.target !== null ? { ...report, target: loaded.target } : report;
  return jsonOut(report.ok ? EXIT_OK : EXIT_REFUSED, JSON.stringify(out));
}

function sha256Utf8(text: string): string {
  return "sha256:" + createHash("sha256").update(text).digest("hex");
}

function parseNonNegIntFlag(raw: string | null, flagName: string): { ok: true; value: number | null } | { ok: false; result: ExperimentalResult } {
  if (raw === null) return { ok: true, value: null };
  const s = raw.trim();
  let n = NaN;
  if (/^0x[0-9a-fA-F]+$/.test(s)) {
    n = parseInt(s.slice(2), 16);
  } else if (/^[0-9]+$/.test(s)) {
    n = Number(s);
  }
  if (!Number.isSafeInteger(n) || n < 0 || n > 0x100_0000) {
    return { ok: false, result: usageError(`--${flagName} must be a non-negative integer or 0x hex value`) };
  }
  return { ok: true, value: n };
}

function isSafeVcName(vcName: string): boolean {
  if (vcName.length === 0) return false;
  for (let i = 0; i < vcName.length; i++) {
    const c = vcName.charCodeAt(i);
    const ok = (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95;
    if (!ok) return false;
  }
  return true;
}

function writeSmtFileSafe(dirPath: string, vcName: string, content: string): boolean {
  if (!isSafeVcName(vcName)) return false;
  const fullPath = join(dirPath, vcName + ".smt2");
  try {
    const existing = lstatSync(fullPath);
    if (existing.isSymbolicLink() || !existing.isFile()) return false;
  } catch {
    // target does not exist yet
  }
  const tmpPath = join(dirPath, "." + vcName + "." + String(process.pid) + ".tmp");
  let wroteTmp = false;
  try {
    writeFileSync(tmpPath, content, { flag: "wx", mode: 0o600 });
    wroteTmp = true;
    renameSync(tmpPath, fullPath);
    return true;
  } catch {
    if (wroteTmp) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore cleanup failure
      }
    }
    return false;
  }
}

/**
 * Parses a WebAssembly `.hex` source using the exact contiguous `parseHexSource` byte layout
 * shared by `prepareProve`, `resolveWasmFuncSelection`, and the editor `ByteSourceMap`.
 * Fails closed if any line declares a non-contiguous ruler offset (`rulerOffset !== runningOffset`)
 * so function byte boundaries can never shift between gapped and ungapped interpretations.
 */
export function parseContiguousWasmHex(
  hexText: string,
): { readonly ok: true; readonly bytes: number[] } | { readonly ok: false; readonly error: string } {
  const parsed = parseHexSource(hexText);
  if (!parsed.ok) {
    return { ok: false, error: parsed.error.message };
  }
  const src = parsed.source;
  let runningOffset = 0;
  for (let i = 0; i < src.parsedLines.length; i++) {
    const line = src.parsedLines[i];
    if (line === undefined) continue;
    if (line.rulerOffset !== null && line.rulerOffset !== runningOffset) {
      return {
        ok: false,
        error: `non-contiguous ruler offset 0x${line.rulerOffset.toString(16)} at line ${String(line.line)} (expected 0x${runningOffset.toString(16)})`,
      };
    }
    runningOffset += line.byteCount;
  }
  return { ok: true, bytes: src.bytes };
}

function readBoundedBytes(path: string, label: string): { ok: true; bytes: number[] } | { ok: false; result: ExperimentalResult } {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return {
          ok: false,
          result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} path refuses symbolic links: ${path}` })),
        };
      }
    } catch {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-found", message: `${label} file not found: ${path}` })),
      };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    const code = msg.indexOf("ELOOP") >= 0 ? "file-symlink-refused" : msg.indexOf("ENOENT") >= 0 ? "file-not-found" : "file-unreadable";
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code, message: `${label} file unreadable: ${path}` })),
    };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-regular", message: `${label} path is not a regular file: ${path}` })) };
    }
    if (st.size > MAX_JSON_CHARS) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })) };
    }
    const limit = MAX_JSON_CHARS + 1;
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < 65536 ? remaining : 65536;
      const chunk = Buffer.alloc(want);
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      chunks.push(n === want ? chunk : chunk.subarray(0, n));
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })) };
    }
    const merged = Buffer.concat(chunks, total);
    const out: number[] = [];
    for (let i = 0; i < merged.length; i++) out.push(merged[i] as number);
    return { ok: true, bytes: out };
  } catch {
    return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} file unreadable: ${path}` })) };
  } finally {
    if (fd >= 0) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

type ThreadsReceiptFields = {
  concurrency_model: WasmThreadsConcurrencyModel;
  shared_memory: boolean;
  atomics_count: number;
  proof_scope: "post-instantiation-invocation";
  blocking_context: "main" | "worker";
  entry_abi_granted: boolean;
  ptr_align: 1 | 2 | 4 | 8 | 16;
  host_memory_model_unverified: true;
  ownership_partition_sha256?: string;
  rely_guarantee_sha256?: string;
  assumptions?: readonly string[];
};

function parseSmtBv32(raw: string): number | null {
  const s = raw.trim();
  if (s.startsWith("#x") || s.startsWith("0x") || s.startsWith("0X")) {
    const hex = s.slice(2);
    if (hex.length === 0 || hex.length > 8) return null;
    const v = parseInt(hex, 16);
    return Number.isSafeInteger(v) ? (v >>> 0) : null;
  }
  if (parseI64Text(s)) return (I64_OUT[0] as number) >>> 0;
  return null;
}

function parseSmtBv64(raw: string): { lo: number; hi: number } | null {
  const s = raw.trim();
  if (s.startsWith("#x") || s.startsWith("0x") || s.startsWith("0X")) {
    const hex = s.slice(2).padStart(16, "0");
    if (hex.length > 16) return null;
    const hi = parseInt(hex.slice(0, 8), 16);
    const lo = parseInt(hex.slice(8, 16), 16);
    if (!Number.isSafeInteger(hi) || !Number.isSafeInteger(lo)) return null;
    return { lo: lo >>> 0, hi: hi >>> 0 };
  }
  if (parseI64Text(s)) {
    return { lo: (I64_OUT[0] as number) >>> 0, hi: (I64_OUT[1] as number) >>> 0 };
  }
  return null;
}

/**
 * Under `interference-havoc`, every solver `SAT` defaults to `UNKNOWN` (`prove-havoc-inconclusive`)
 * unless replaying the extracted concrete parameter model through the built-in interpreter
 * (un-interfered and across deterministic interference-injector seeds) reproduces an actual trap.
 */
function replayHavocCounterexampleTrap(
  moduleBytes: readonly number[] | null,
  funcIndex: number | null,
  ce: ProofCounterexample | null,
): boolean {
  if (moduleBytes === null || funcIndex === null || ce === null) return false;
  const dec = decodeInterpWasmModule(Uint8Array.from(moduleBytes));
  if (!dec.ok) return false;
  const mod = dec.module;
  let importedFuncs = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if (mod.imports[i]!.desc.kind === "func") importedFuncs += 1;
  }
  const defIdx = funcIndex - importedFuncs;
  if (defIdx < 0 || defIdx >= mod.funcTypeIndices.length) return false;
  const typeIdx = mod.funcTypeIndices[defIdx] as number;
  const funcType = mod.types[typeIdx];
  if (funcType === undefined) return false;

  const byName = new Map<string, string>();
  for (let i = 0; i < ce.assignments.length; i++) {
    const a = ce.assignments[i]!;
    byName.set(a.name, a.value);
  }
  const args: WasmValue[] = [];
  for (let i = 0; i < funcType.params.length; i++) {
    const pt = funcType.params[i]!;
    const raw = byName.get("w0_local" + String(i));
    if (pt === "i32") {
      if (raw === undefined) {
        args.push(i32Val(0));
      } else {
        const v = parseSmtBv32(raw);
        if (v === null) return false;
        args.push(i32Val(v));
      }
    } else if (pt === "i64") {
      if (raw === undefined) {
        args.push(i64Val(0, 0));
      } else {
        const v = parseSmtBv64(raw);
        if (v === null) return false;
        args.push(i64Val(v.lo, v.hi));
      }
    } else {
      return false;
    }
  }

  // Build synthetic shared memory import if memory 0 is imported (capped at 16 MiB for replay safety).
  const MAX_REPLAY_MEM_BYTES = 16 * 1024 * 1024;
  const buildImports = (): ImportEntry[] | null => {
    const entries: ImportEntry[] = [];
    for (let i = 0; i < mod.imports.length; i++) {
      const imp = mod.imports[i]!;
      if (imp.desc.kind === "memory") {
        const lim = imp.desc.memoryType.limits;
        const byteLen = lim.min * WASM_PAGE_BYTES;
        if ((lim.minHi ?? 0) !== 0 || byteLen > MAX_REPLAY_MEM_BYTES) return null;
        let memBytes: Uint8Array;
        try {
          memBytes = new Uint8Array(byteLen);
        } catch {
          return null;
        }
        const hostMem: HostMemory = {
          bytes: memBytes,
          maxPages: lim.max,
          maxPagesHi: lim.maxHi ?? 0,
          isMemory64: lim.memory64 === true,
          isShared: lim.shared === true,
        };
        entries.push({
          module: imp.module,
          name: imp.name,
          kind: "memory",
          func: null,
          global: null,
          table: null,
          memory: hostMem,
        });
      } else {
        return null;
      }
    }
    return entries;
  };

  for (let pass = 0; pass <= 8; pass++) {
    const imports = buildImports();
    if (imports === null) return false;
    const instRes = instantiateModule(mod, {
      limits: { fuel: 50_000, timeoutMs: 200, maxMemoryBytes: MAX_REPLAY_MEM_BYTES },
      imports,
      hooks: null,
      interference: pass === 0 ? null : { seed: pass },
    });
    if (!instRes.ok) {
      continue;
    }
    const prep = prepareCallByIndex(instRes.instance, funcIndex, args);
    if (!prep.ok) return false;
    const runRes = runInterpInstance(instRes.instance);
    if (runRes.status === "trapped") {
      return true;
    }
  }
  return false;
}

type PeSymbolProvenance = {
  readonly pe_sha256: string;
  readonly target: string;
  readonly kind: string;
  readonly symbol: string;
  readonly rva: string;
  readonly vaddr: string;
  readonly file_offset: number;
  readonly size: number;
  readonly code_sha256: string;
  readonly abi: string;
  readonly signature: string | null;
};

type MachOSymbolProvenance = {
  readonly macho_sha256: string;
  readonly target: string;
  readonly filetype: string;
  readonly symbol: string;
  readonly vaddr: string;
  readonly file_offset: number;
  readonly size: number;
  readonly code_sha256: string;
  readonly abi: string;
  readonly signature: string | null;
};

function specSortBitWidth(sort: SpecSort): 8 | 16 | 32 | 64 {
  if (sort === "u8" || sort === "bool") return 8;
  if (sort === "u32") return 32;
  return 64;
}

function specSpanExprToContractJson(
  expr: NonNullable<Extract<SpecParam, { kind: "ptr" }>["spanExpr"]>,
  intParamRegByName: ReadonlyMap<string, string>,
): string | null {
  if (expr.op === "const") {
    return '{"op":"const","value":' + String(expr.value) + "}";
  }
  if (expr.op === "param") {
    const reg = intParamRegByName.get(expr.name);
    if (reg === undefined) return null;
    return '{"op":"param","reg":' + JSON.stringify(reg) + "}";
  }
  const a = specSpanExprToContractJson(expr.a, intParamRegByName);
  const b = specSpanExprToContractJson(expr.b, intParamRegByName);
  if (a === null || b === null) return null;
  return '{"op":' + JSON.stringify(expr.op) + ',"a":' + a + ',"b":' + b + "}";
}

/**
 * Derives a standalone native `RoutineContract` and ABI-bound `RoutineSpec` view
 * strictly from `spec.json` only (zero input from untrusted `proof.json` hints).
 *
 * Uses the fixed platform positional register ABI (System V AMD64 on `linux-x86_64`,
 * AAPCS64 on `linux-aarch64`) and requires every pointer parameter to declare an explicit
 * span. Every proof using this synthetic view MUST emit `caller_disjointness_assumed`
 * and downgrade its verdict to `CONDITIONAL_PROVED`.
 */
function buildStandaloneNativeCtView(
  spec: RoutineSpec,
  target: "linux-x86_64" | "linux-aarch64",
  profile: LeafProfile,
  routineBytes: readonly number[],
): { ok: true; contract: RoutineContract; spec: RoutineSpec } | { ok: false; message: string } {
  const isArm64 = target === "linux-aarch64";
  const argRegs = isArm64
    ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const retRegs = isArm64 ? ["x0", "x1"] : ["rax", "rdx"];
  if (spec.params.length > argRegs.length) {
    return {
      ok: false,
      message: `${target} standalone side-channel proof supports at most ${String(argRegs.length)} positional parameters without --contract (got ${String(spec.params.length)})`,
    };
  }
  if (spec.returns.length > retRegs.length) {
    return {
      ok: false,
      message: `${target} standalone side-channel proof supports at most ${String(retRegs.length)} positional returns without --contract (got ${String(spec.returns.length)})`,
    };
  }

  const intParamRegByName = new Map<string, string>();
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind === "int") {
      intParamRegByName.set(p.name, argRegs[i] as string);
    }
  }

  const contractParamJsons: string[] = [];
  const boundParams: SpecParam[] = [];
  let hasWritablePtr = false;
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const reg = argRegs[i] as string;
    if (p.kind === "int") {
      const width = specSortBitWidth(p.sort);
      contractParamJsons.push(
        '{"reg":' +
          JSON.stringify(reg) +
          ',"name":' +
          JSON.stringify(p.name) +
          ',"kind":"int","width":' +
          String(width) +
          ',"signed":false,"min":0,"max":"profile.max_input_bytes"}',
      );
      boundParams.push({ ...p, abiReg: reg });
    } else if (p.kind === "ptr") {
      if (p.access !== "read") hasWritablePtr = true;
      let spanJson: string | null = null;
      if (p.spanParam !== null && p.fixedSpan !== null) {
        return { ok: false, message: `pointer parameter '${p.name}' has conflicting dual span_param and fixed_span` };
      }
      if (p.spanExpr !== null) {
        spanJson = specSpanExprToContractJson(p.spanExpr, intParamRegByName);
      } else if (p.spanParam !== null) {
        const sReg = intParamRegByName.get(p.spanParam);
        if (sReg !== undefined) spanJson = '{"op":"param","reg":' + JSON.stringify(sReg) + "}";
      } else if (p.fixedSpan !== null) {
        spanJson = '{"op":"const","value":' + String(p.fixedSpan) + "}";
      }
      if (spanJson === null) {
        return {
          ok: false,
          message: `standalone ${target} side-channel proof requires pointer parameter '${p.name}' to declare a valid fixed_span, span_param, or span_expr in spec.json (or pass --contract)`,
        };
      }
      const regionsJson =
        p.access === "read"
          ? '["buf","rodata","scratch","arena","framebuf","stack"]'
          : '["scratch","arena","framebuf","stack"]';
      contractParamJsons.push(
        '{"reg":' +
          JSON.stringify(reg) +
          ',"name":' +
          JSON.stringify(p.name) +
          ',"kind":"ptr","access":' +
          JSON.stringify(p.access) +
          ',"regions":' +
          regionsJson +
          ',"span_bytes":' +
          spanJson +
          ',"align":1,"nullable":' +
          (p.nullable ? "true" : "false") +
          "}",
      );
      boundParams.push({ ...p, abiReg: reg });
    } else {
      return {
        ok: false,
        message: `standalone ${target} side-channel proof without --contract does not support parameter '${p.name}' of kind '${p.kind}'`,
      };
    }
  }

  const contractReturnJsons: string[] = [];
  const boundReturns: SpecResult[] = [];
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    const reg = retRegs[i] as string;
    if (r.sort === "f32" || r.sort === "f64") {
      return {
        ok: false,
        message: `standalone ${target} side-channel proof without --contract does not support float return '${r.name}'`,
      };
    }
    const width = specSortBitWidth(r.sort);
    contractReturnJsons.push(
      '{"reg":' +
        JSON.stringify(reg) +
        ',"name":' +
        JSON.stringify(r.name) +
        ',"kind":"int","width":' +
        String(width) +
        ',"signed":false,"min":0,"max":"profile.max_u64"}',
    );
    boundReturns.push({ ...r, abiReg: reg });
  }

  const isVectorProfile =
    profile.id === "zerolang-neon-arm64-v1" ||
    profile.id === "zerolang-simd-v1" ||
    profile.id === "zerolang-avx2-v1" ||
    profile.id === "zerolang-avx512-v1";
  const clobbers: string[] = isArm64
    ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "flags"]
    : ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"];
  const preserves: string[] = isArm64
    ? ["x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"]
    : ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"];
  if (isVectorProfile && isArm64) {
    for (let v = 0; v < 32; v++) {
      if (v >= 8 && v <= 15) preserves.push("v" + String(v));
      else clobbers.push("v" + String(v));
    }
  } else if (isVectorProfile && !isArm64) {
    for (let v = 0; v < 16; v++) clobbers.push("xmm" + String(v));
  }

  const rawStack = spec.stackBytes > 0 ? spec.stackBytes : Math.min(4096, profile.maxFrameBytes);
  const stackBytes = Math.min(4096, Math.max(0, Math.ceil(rawStack / 8) * 8));
  const codeHashBuf = Buffer.alloc(routineBytes.length);
  for (let i = 0; i < routineBytes.length; i++) codeHashBuf[i] = routineBytes[i] as number;
  const codeSha = "sha256:" + createHash("sha256").update(codeHashBuf).digest("hex");

  const disjointJsons: string[] = [];
  for (let i = 0; i < spec.disjointPairs.length; i++) {
    const dp = spec.disjointPairs[i] as [string, string];
    disjointJsons.push("[" + JSON.stringify(dp[0]) + "," + JSON.stringify(dp[1]) + "]");
  }

  const contractJsonText =
    '{"schema":' +
    JSON.stringify(isVectorProfile ? "zerolang-contract-v2" : "zerolang-contract-v1") +
    ',"id":"standalone/spec_derived_ct","version":"0.0.0","target":' +
    JSON.stringify(target) +
    ',"isa_profile":' +
    JSON.stringify(profile.id) +
    ',"verification_mode":"self_verified","code_sha256":' +
    JSON.stringify(codeSha) +
    ',"code_bytes":' +
    String(routineBytes.length) +
    ',"rodata":null,"allowed_entry_offsets":[0],"abi":{"params":[' +
    contractParamJsons.join(",") +
    '],"returns":[' +
    contractReturnJsons.join(",") +
    '],"clobbers":' +
    JSON.stringify(clobbers) +
    ',"preserves":' +
    JSON.stringify(preserves) +
    ',"stack_bytes":' +
    String(stackBytes) +
    ',"stack_align":' +
    String(isArm64 ? 16 : 8) +
    '},"memory":{"side_effect_class":' +
    JSON.stringify(hasWritablePtr ? "mem_write" : "pure") +
    ',"disjoint_pairs":[' +
    disjointJsons.join(",") +
    '],"writes_only_declared_params":true},"termination":{"kind":"straight_line"}}';

  const parsedJson = parseJson(contractJsonText);
  if (!parsedJson.ok) {
    return { ok: false, message: `failed to construct standalone contract: ${parsedJson.message}` };
  }
  const validated = validateContract(parsedJson.value);
  if (!validated.ok) {
    const errParts: string[] = [];
    for (let i = 0; i < validated.errors.length; i++) {
      const e = validated.errors[i]!;
      errParts.push(`${e.path}: ${e.message}`);
    }
    return {
      ok: false,
      message: `standalone spec-only contract validation failed: ${errParts.join("; ")}`,
    };
  }
  return {
    ok: true,
    contract: validated.value,
    spec: {
      ...spec,
      params: boundParams,
      returns: boundReturns,
    },
  };
}

type PreparedProve =
  | { kind: "done"; result: ExperimentalResult }
  | {
      kind: "solve";
      target: ProofTarget;
      lowering: string;
      irSchema: string | null;
      threadsReceipt: ThreadsReceiptFields | null;
      assumptionLedger: readonly ProofAssumptionEntry[];
      havocReplayBytes: readonly number[] | null;
      havocReplayFuncIndex: number | null;
      proofMode: "full" | "functional" | "side-channel";
      smtOnlyGate: boolean;
      hasSecrets: boolean;
      hasPendingTier2: boolean;
      callerDisjointnessAssumed: boolean;
      profileId: string;
      nativeAbiId: string | null;
      resolvedBindings: ProofResolvedBindings | null;
      nativeFpEnv: ProofFpEnvSeal | null;
      nativeCallerStackWindow: ProofCallerStackWindowSeal | null;
      codeBytes: number;
      insnCount: number;
      codeSha256: string;
      codeVa: number | null;
      rodataVa: number | null;
      rodataOffset: number | null;
      rodataBytes: number | null;
      rodataSha256: string | null;
      elfSegmentAlign: number | null;
      contractSha256: string | null;
      specSha256: string;
      hintsSha256: string | null;
      bindingsSha256: string | null;
      vcSetSha256: string;
      vcs: readonly VcSolveInput[];
      calleeEvidence: readonly SolvedQueryRecord[];
      plan: Extract<ResolvedSolverPlan, { ok: true }>;
      crosscheckSolver: boolean;
      timeoutMs: number;
      rlimit: number | null;
      seed: number;
      cacheEnabled: boolean;
      cacheDir: string;
      cacheMaxBytes: number;
      cacheKey: string;
      jobs: number;
      usePersistentZ3: boolean;
      subject: ProofSubject;
      pathCoverage: ProofPathCoverage;
      pathCoveragePlan: EntryWitnessPlan | null;
      relaxedDivergencePlan: RelaxedDivergencePlan | null;
      solverBinarySha256: string | null;
      solverTrusted: boolean;
      solverProvenance: SolverProvenance;
      buildSideChannelReceipt: (erasureStatus: SecretErasureStatus) => SideChannelReceipt;
      elfSymbol: ElfSymbolProvenance | null;
      peSymbol: PeSymbolProvenance | null;
      machoSymbol: MachOSymbolProvenance | null;
      assumedCallees: readonly AssumedCalleeReceipt[] | null;
      callerPremises: readonly string[] | null;
    };

function donePrep(result: ExperimentalResult): PreparedProve {
  return { kind: "done", result };
}

function sha256BytesHex(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) buf[i] = bytes[i] as number;
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function prepareProve(
  args: readonly string[],
  hexTextOverride?: string,
  touchCacheMtime = true,
): PreparedProve {
  const flags = parseFlags(args);
  const cacheDirRaw = flagValue(flags, "cache-dir");
  const cacheDir = cacheDirRaw !== null && cacheDirRaw.length > 0 ? cacheDirRaw : defaultProveCacheDir();
  const clearCacheFlag = flags.some((f) => f.name === "clear-cache");
  if (clearCacheFlag) {
    const cleared = clearProofCache(cacheDir);
    if (!cleared.ok) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            action: "clear-cache",
            code: cleared.code,
            message: cleared.message,
          }),
        ),
      );
    }
    return donePrep(
      jsonOut(
        EXIT_OK,
        JSON.stringify({
          ok: true,
          action: "clear-cache",
          cache_dir: cleared.cacheDir,
          removed_entries: cleared.removedEntries,
          freed_bytes: cleared.freedBytes,
        }),
      ),
    );
  }

  const noCacheFlag = flags.some((f) => f.name === "no-cache");
  const cacheMaxMbRaw = flagValue(flags, "cache-max-mb");
  let cacheMaxMb = PROVE_CACHE_DEFAULT_MAX_MB;
  if (cacheMaxMbRaw !== null) {
    const parsedMb = Number(cacheMaxMbRaw);
    if (!Number.isInteger(parsedMb) || parsedMb < 1 || parsedMb > 10_240) {
      return donePrep(usageError("--cache-max-mb must be an integer in [1, 10240]"));
    }
    cacheMaxMb = parsedMb;
  }
  const cacheMaxBytes = cacheMaxMb * 1024 * 1024;
  let cacheEnabled = !noCacheFlag;

  const elfPath = flagValue(flags, "elf");
  const pePath = flagValue(flags, "pe");
  const machoPath = flagValue(flags, "macho");
  const symbolName = flagValue(flags, "symbol");
  const symbolVaRaw = flagValue(flags, "symbol-va");
  const abiFlag = flagValue(flags, "abi");
  const signatureFlag = flagValue(flags, "signature");
  const callerStackBytesFlag = flagValue(flags, "caller-stack-bytes");
  const rodataHexFlag = flagValue(flags, "rodata-hex");
  const rodataVaFlag = flagValue(flags, "rodata-va");
  const codeVaFlag = flagValue(flags, "code-va");
  const explicitTargetFlag = flagValue(flags, "target");

  const hasElf = elfPath !== null && elfPath.length > 0;
  const hasPe = pePath !== null && pePath.length > 0;
  const hasMachO = machoPath !== null && machoPath.length > 0;
  if ((elfPath !== null && !hasElf) || (pePath !== null && !hasPe) || (machoPath !== null && !hasMachO)) {
    return donePrep(usageError("--elf, --pe, and --macho require a non-empty file path"));
  }
  const nativeContainerCount = (hasElf ? 1 : 0) + (hasPe ? 1 : 0) + (hasMachO ? 1 : 0);
  if (nativeContainerCount > 1) {
    return donePrep(usageError("pass only one of --elf, --pe, or --macho"));
  }
  if (nativeContainerCount === 0 && (symbolName !== null || symbolVaRaw !== null)) {
    return donePrep(usageError("--symbol and --symbol-va require --elf <path>, --pe <path>, or --macho <path>"));
  }
  let resolvedElfSymbol: ResolvedElfSymbol | null = null;
  let elfCalleeCtx: ElfCalleeContext | null = null;
  let resolvedPeSymbol: ResolvedPeSymbol | null = null;
  let resolvedParsedPe: ParsedForeignPe | null = null;
  let resolvedMachOSymbol: ResolvedMachOSymbol | null = null;
  let resolvedParsedMachO: ParsedForeignMachO | null = null;
  if (hasElf && elfPath !== null) {
    if (flagValue(flags, "hex") !== null || flagValue(flags, "dir") !== null || flagValue(flags, "wasm") !== null) {
      return donePrep(usageError("--elf cannot be combined with --hex, --dir, or --wasm"));
    }
    if (symbolName === null || symbolName.length === 0) {
      return donePrep(usageError("--elf requires --symbol <name>"));
    }
    const vaRes = parseNonNegIntFlag(symbolVaRaw, "symbol-va");
    if (!vaRes.ok) return donePrep(vaRes.result);
    const elfRead = readForeignElfFileBounded(elfPath, MAX_FOREIGN_ELF_BYTES);
    if (elfRead.ok === false) {
      if (elfRead.kind === "too-large") {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              code: "elf-too-large",
              message: `${elfPath} is ${String(elfRead.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
            }),
          ),
        );
      }
      return donePrep(usageError(elfRead.detail));
    }
    const parsedElf = parseForeignElf(elfRead.bytes);
    if (parsedElf.ok === false) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsedElf.code, message: parsedElf.message })));
    }
    if (explicitTargetFlag !== null && explicitTargetFlag !== parsedElf.elf.target) {
      return donePrep(
        usageError(`--target "${explicitTargetFlag}" conflicts with ELF e_machine target "${parsedElf.elf.target}"`),
      );
    }
    const symRes = resolveElfSymbol(elfRead.bytes, parsedElf.elf, symbolName, vaRes.value);
    if (symRes.ok === false) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify(symRes)));
    }
    resolvedElfSymbol = symRes.resolved;
    elfCalleeCtx = { bytes: elfRead.bytes, elf: parsedElf.elf };
  } else if (hasPe && pePath !== null) {
    if (flagValue(flags, "hex") !== null || flagValue(flags, "dir") !== null || flagValue(flags, "wasm") !== null) {
      return donePrep(usageError("--pe cannot be combined with --hex, --dir, or --wasm"));
    }
    if (symbolName === null || symbolName.length === 0) {
      return donePrep(usageError("--pe requires --symbol <name>"));
    }
    const vaRes = parseNonNegIntFlag(symbolVaRaw, "symbol-va");
    if (!vaRes.ok) return donePrep(vaRes.result);
    const peRead = readForeignPeFileBounded(pePath, MAX_FOREIGN_PE_BYTES);
    if (peRead.ok === false) {
      if (peRead.kind === "too-large") {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              code: "pe-too-large",
              message: `${pePath} is ${String(peRead.size)} bytes, past the ${String(MAX_FOREIGN_PE_BYTES)}-byte limit`,
            }),
          ),
        );
      }
      return donePrep(usageError(peRead.detail));
    }
    const parsedPe = parseForeignPe(peRead.bytes);
    if (parsedPe.ok === false) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsedPe.code, message: parsedPe.message })));
    }
    if (explicitTargetFlag !== null && explicitTargetFlag !== parsedPe.pe.target && explicitTargetFlag !== parsedPe.pe.arch_id) {
      return donePrep(
        usageError(`--target "${explicitTargetFlag}" conflicts with PE target "${parsedPe.pe.target}"`),
      );
    }
    const symRes = resolvePeSymbol(peRead.bytes, parsedPe.pe, symbolName, vaRes.value);
    if (symRes.ok === false) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify(symRes)));
    }
    const relocCheck = checkPeSymbolRelocationFree(parsedPe.pe, symRes.symbol);
    if (relocCheck.ok === false) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify(relocCheck)));
    }
    resolvedPeSymbol = symRes;
    resolvedParsedPe = parsedPe.pe;
  } else if (hasMachO && machoPath !== null) {
    if (flagValue(flags, "hex") !== null || flagValue(flags, "dir") !== null || flagValue(flags, "wasm") !== null) {
      return donePrep(usageError("--macho cannot be combined with --hex, --dir, or --wasm"));
    }
    if (symbolName === null || symbolName.length === 0) {
      return donePrep(usageError("--macho requires --symbol <name>"));
    }
    const vaRes = parseNonNegIntFlag(symbolVaRaw, "symbol-va");
    if (!vaRes.ok) return donePrep(vaRes.result);
    const machoArchRaw = flagValue(flags, "arch");
    let machoArch: ForeignMachOArchSelector | null = null;
    if (machoArchRaw !== null) {
      const norm = normalizeMachOArchSelector(machoArchRaw);
      if (norm === null) {
        return donePrep(usageError(`invalid --arch "${machoArchRaw}" (expected x86_64 or arm64)`));
      }
      machoArch = norm;
    }
    const machoRead = readForeignMachOFileBounded(machoPath, MAX_FOREIGN_FAT_MACHO_BYTES);
    if (machoRead.ok === false) {
      if (machoRead.kind === "too-large") {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              code: "macho-too-large",
              message: `${machoPath} is ${String(machoRead.size)} bytes, past the ${String(MAX_FOREIGN_FAT_MACHO_BYTES)}-byte limit`,
            }),
          ),
        );
      }
      return donePrep(usageError(machoRead.detail));
    }
    const parsedMachO = parseForeignMachO(machoRead.bytes, { arch: machoArch });
    if (parsedMachO.ok === false) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsedMachO.code, message: parsedMachO.message })));
    }
    if (
      explicitTargetFlag !== null &&
      explicitTargetFlag !== parsedMachO.macho.target &&
      explicitTargetFlag !== parsedMachO.macho.arch_id
    ) {
      return donePrep(
        usageError(`--target "${explicitTargetFlag}" conflicts with Mach-O target "${parsedMachO.macho.target}"`),
      );
    }
    const symRes = resolveMachOSymbol(machoRead.bytes, parsedMachO.macho, symbolName, vaRes.value);
    if (symRes.ok === false) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify(symRes)));
    }
    const fixupCheck = checkMachOSymbolFixupFree(parsedMachO.macho, symRes.symbol);
    if (fixupCheck.ok === false) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify(fixupCheck)));
    }
    resolvedMachOSymbol = symRes;
    resolvedParsedMachO = parsedMachO.macho;
  }

  const normalizedExplicitTarget =
    resolvedPeSymbol !== null && explicitTargetFlag === resolvedPeSymbol.target
      ? resolvedPeSymbol.arch_id
      : resolvedMachOSymbol !== null && explicitTargetFlag === resolvedMachOSymbol.target
        ? resolvedMachOSymbol.arch_id
        : explicitTargetFlag;
  const targetRaw =
    normalizedExplicitTarget ??
    (resolvedElfSymbol !== null
      ? resolvedElfSymbol.target
      : resolvedPeSymbol !== null
        ? resolvedPeSymbol.arch_id
        : resolvedMachOSymbol !== null
          ? resolvedMachOSymbol.arch_id
          : "linux-x86_64");
  if (!isProofTarget(targetRaw)) {
    return donePrep(
      usageError(
        "--target must be 'linux-x86_64', 'linux-aarch64', 'wasm32', 'wasm64', 'wasm32-threads', or 'wasm64-threads'",
      ),
    );
  }
  const target: ProofTarget = targetRaw;
  const isWasmThreadsTarget = target === "wasm32-threads" || target === "wasm64-threads";
  const isWasmTarget = target === "wasm32" || target === "wasm64" || isWasmThreadsTarget;
  const blockingContextRaw = flagValue(flags, "blocking-context") ?? "main";
  if (blockingContextRaw !== "main" && blockingContextRaw !== "worker") {
    return donePrep(usageError("--blocking-context must be 'main' or 'worker'"));
  }
  const blockingContext: "main" | "worker" = blockingContextRaw;
  const concurrencyModelRaw = flagValue(flags, "concurrency-model") ?? "single-thread-atomics";
  if (
    concurrencyModelRaw !== "single-thread-atomics" &&
    concurrencyModelRaw !== "interference-havoc" &&
    concurrencyModelRaw !== "disjoint-regions" &&
    concurrencyModelRaw !== "rely-guarantee"
  ) {
    return donePrep(
      usageError(
        "--concurrency-model must be 'single-thread-atomics', 'interference-havoc', 'disjoint-regions', or 'rely-guarantee'",
      ),
    );
  }
  const concurrencyModel: WasmThreadsConcurrencyModel = concurrencyModelRaw;
  if (concurrencyModel !== "single-thread-atomics" && !isWasmThreadsTarget) {
    return donePrep(
      usageError(`--concurrency-model ${concurrencyModel} requires --target wasm32-threads or wasm64-threads`),
    );
  }
  const ownershipPath = flagValue(flags, "ownership");
  const relyGuaranteePath = flagValue(flags, "rely-guarantee");
  let ownershipSpec: WasmOwnershipSpec | null = null;
  let ownershipSha256: string | null = null;
  let relyGuaranteeSpec: WasmRelyGuaranteeSpec | null = null;
  let relyGuaranteeSha256: string | null = null;
  if (ownershipPath !== null && ownershipPath.length > 0) {
    if (!isWasmThreadsTarget) {
      return donePrep(usageError("--ownership requires --target wasm32-threads or wasm64-threads"));
    }
    const ownRead = readBoundedUtf8(ownershipPath, "ownership");
    if (!ownRead.ok) return donePrep(ownRead.result);
    const ownParsed = parseWasmOwnershipJson(ownRead.text);
    if (!ownParsed.ok) {
      return donePrep(
        jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "prove-ownership-invalid", message: ownParsed.message })),
      );
    }
    ownershipSpec = ownParsed.spec;
    ownershipSha256 = "sha256:" + createHash("sha256").update(ownRead.text, "utf8").digest("hex");
  }
  if (relyGuaranteePath !== null && relyGuaranteePath.length > 0) {
    if (!isWasmThreadsTarget) {
      return donePrep(usageError("--rely-guarantee requires --target wasm32-threads or wasm64-threads"));
    }
    const rgRead = readBoundedUtf8(relyGuaranteePath, "rely-guarantee");
    if (!rgRead.ok) return donePrep(rgRead.result);
    const rgParsed = parseWasmRelyGuaranteeJson(rgRead.text);
    if (!rgParsed.ok) {
      return donePrep(
        jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "prove-rg-invalid", message: rgParsed.message })),
      );
    }
    relyGuaranteeSpec = rgParsed.spec;
    relyGuaranteeSha256 = "sha256:" + createHash("sha256").update(rgRead.text, "utf8").digest("hex");
  }
  if (isConditionalConcurrencyModel(concurrencyModel) && ownershipSpec === null) {
    return donePrep(usageError(`--concurrency-model ${concurrencyModel} requires --ownership <path.json>`));
  }
  if (concurrencyModel === "rely-guarantee" && relyGuaranteeSpec === null) {
    return donePrep(usageError("--concurrency-model rely-guarantee requires --rely-guarantee <path.json>"));
  }
  if (relyGuaranteeSpec !== null && concurrencyModel !== "rely-guarantee") {
    return donePrep(
      usageError(`--rely-guarantee is only valid with --concurrency-model rely-guarantee (got '${concurrencyModel}')`),
    );
  }
  const fpModelFlag = flagValue(flags, "fp-model");
  const fpModelRaw = fpModelFlag ?? "refuse";
  if (fpModelRaw !== "refuse" && fpModelRaw !== "opaque-bv" && fpModelRaw !== "ieee") {
    return donePrep(usageError("--fp-model must be 'refuse', 'opaque-bv', or 'ieee'"));
  }
  let fpModel: "refuse" | "opaque-bv" | "ieee" = fpModelRaw;
  if (fpModel === "opaque-bv" && !isWasmTarget) {
    return donePrep(usageError("--fp-model opaque-bv requires a WebAssembly target (--target wasm32|wasm64|wasm32-threads|wasm64-threads)"));
  }
  const parsedWasmFeatures = parseWasmFeaturesFromArgv(args);
  if (parsedWasmFeatures.ok === false) {
    return donePrep(usageError("prove: " + parsedWasmFeatures.message));
  }
  const wasmFeatures = parsedWasmFeatures.features;
  if (hasAnyWasmFeature(wasmFeatures) && !isWasmTarget) {
    return donePrep(usageError("--wasm-features requires a WebAssembly target (--target wasm32|wasm64|wasm32-threads|wasm64-threads)"));
  }
  const wasmPath = flagValue(flags, "wasm");
  const funcSelector = flagValue(flags, "func");
  if (isWasmTarget && (funcSelector === null || funcSelector.length === 0)) {
    return donePrep(usageError(`${target} prove requires --func <export-name-or-index>`));
  }

  let hexPath: string | null = null;
  let specPath: string;
  let contractPath: string | null = null;
  let hintsPath: string | null = null;
  if (resolvedElfSymbol !== null || resolvedPeSymbol !== null || resolvedMachOSymbol !== null) {
    const rawSpec = flagValue(flags, "spec");
    if (rawSpec === null || rawSpec.length === 0) {
      return donePrep(usageError("missing required --spec <path>"));
    }
    specPath = rawSpec;
    contractPath = flagValue(flags, "contract");
    hintsPath = flagValue(flags, "hints");
  } else if (isWasmTarget && wasmPath !== null && wasmPath.length > 0) {
    const rawSpec = flagValue(flags, "spec");
    if (rawSpec === null || rawSpec.length === 0) {
      return donePrep(usageError("missing required --spec <path>"));
    }
    specPath = rawSpec;
    contractPath = flagValue(flags, "contract");
    hintsPath = flagValue(flags, "hints");
  } else {
    const discovered = discoverAnatomyProofTarget({
      dir: flagValue(flags, "dir"),
      hexPath: flagValue(flags, "hex"),
      specPath: flagValue(flags, "spec"),
      contractPath: flagValue(flags, "contract"),
      hintsPath: flagValue(flags, "hints"),
      arch:
        flagValue(flags, "arch") ??
        (target === "wasm64-threads"
          ? "wasm64-threads"
          : target === "wasm32-threads"
            ? "wasm32-threads"
            : target === "wasm64"
              ? "wasm64"
              : target === "wasm32"
                ? "wasm32"
                : target === "linux-aarch64"
                  ? "aarch64"
                  : null),
      routine: flagValue(flags, "routine"),
    });
    if (!discovered.ok) {
      return donePrep(
        discovered.code === "usage"
          ? usageError(discovered.message)
          : jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: discovered.code, message: discovered.message })),
      );
    }
    hexPath = discovered.hexPath;
    specPath = discovered.specPath;
    contractPath = discovered.contractPath;
    hintsPath = discovered.hintsPath;
  }
  const specFile = readBoundedUtf8(specPath, "spec");
  if (!specFile.ok) return donePrep(specFile.result);

  let contractText: string | null = null;
  let parsedContract: RoutineContract | null = null;
  if (contractPath !== null && contractPath.length > 0) {
    const cFile = readBoundedContractUtf8(contractPath, target);
    if (!cFile.ok) return donePrep(cFile.result);
    contractText = cFile.text;
  }
  const parsedSpec = parseAndValidateSpec(specFile.text, contractText);
  if (!parsedSpec.ok) {
    return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsedSpec.code, message: parsedSpec.message })));
  }
  if (contractText !== null) {
    const cJson = parseJson(contractText);
    if (!cJson.ok) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-invalid", message: cJson.message })));
    }
    const cValid = validateContract(cJson.value);
    if (!cValid.ok) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-invalid", message: cValid.errors[0]?.message ?? "invalid contract" })));
    }
    if (isWasmTarget || cValid.value.target !== target) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-unsupported-target",
            message: `${target} prover does not support contract target "${cValid.value.target}"`,
          }),
        ),
      );
    }
    parsedContract = cValid.value;
  }

  const profileRaw = flagValue(flags, "profile");
  let profile: LeafProfile | null;
  if (target === "linux-aarch64") {
    if (profileRaw !== null) {
      profile = arm64ProfileById(profileRaw);
    } else if (parsedContract !== null) {
      profile = arm64ProfileById(parsedContract.isa_profile) ?? LEAF_ARM64_PROFILE;
    } else {
      profile = LEAF_ARM64_PROFILE;
    }
  } else {
    if (profileRaw !== null) {
      profile = profileById(profileRaw);
    } else if (parsedContract !== null) {
      profile = profileById(parsedContract.isa_profile) ?? FUNC_V2_PROFILE;
    } else {
      profile = FUNC_V2_PROFILE;
    }
  }
  if (profile === null) {
    return donePrep(usageError(`unknown --profile "${String(profileRaw)}" for target "${target}"`));
  }

  // Enforce native ABI rules fail-closed for PE and Mach-O symbol proofs:
  // - Windows x64 PE requires Win64 ABI (`win64`: rcx/rdx/r8/r9, xmm6..15 preserved, 0-byte red zone);
  // - Windows ARM64 PE & macOS ARM64 Mach-O require `aapcs64`;
  // - macOS x86-64 Mach-O requires `sysv`.
  // Refuses `zerolang-leaf-v1` or missing `--signature`/`--contract` so native symbols never inherit
  // implicit zerolang buffer preconditions that native callers do not promise.
  if (resolvedPeSymbol !== null) {
    const requiredPeAbi = resolvedPeSymbol.target === "win32-aarch64" ? "aapcs64" : "win64";
    if (abiFlag !== null && abiFlag !== requiredPeAbi) {
      return donePrep(
        usageError(`prove --pe on ${resolvedPeSymbol.target} requires --abi ${requiredPeAbi} (got "${abiFlag}")`),
      );
    }
    if (signatureFlag === null && parsedContract === null) {
      return donePrep(
        usageError(
          `prove --pe on ${resolvedPeSymbol.target} requires --signature <id> or --contract <path> (with native --abi ${requiredPeAbi})`,
        ),
      );
    }
  }
  if (resolvedMachOSymbol !== null) {
    const requiredMachOAbi = resolvedMachOSymbol.target === "darwin-aarch64" ? "aapcs64" : "sysv";
    if (abiFlag !== null && abiFlag !== requiredMachOAbi) {
      return donePrep(
        usageError(`prove --macho on ${resolvedMachOSymbol.target} requires --abi ${requiredMachOAbi} (got "${abiFlag}")`),
      );
    }
    if (signatureFlag === null && parsedContract === null) {
      return donePrep(
        usageError(
          `prove --macho on ${resolvedMachOSymbol.target} requires --signature <id> or --contract <path> (with native --abi ${requiredMachOAbi})`,
        ),
      );
    }
  }
  const effectiveProveAbiFlag: string | null =
    abiFlag !== null
      ? abiFlag
      : resolvedPeSymbol !== null
        ? (resolvedPeSymbol.target === "win32-aarch64" ? "aapcs64" : "win64")
        : resolvedMachOSymbol !== null
          ? (resolvedMachOSymbol.target === "darwin-aarch64" ? "aapcs64" : "sysv")
          : null;

  let foreignAbiCtx: ForeignAbiVerifyContext | null = null;
  let proveCallerStackWindow: ProveCallerStackWindow | null = null;
  let effectiveAbiId: string = profile.abi;
  let effectiveSignatureId: string | null = null;
  let effectiveCallerStackBytes = 0;
  let defaultForeignBindings: ForeignProveDefaults | null = null;
  if (effectiveProveAbiFlag !== null || signatureFlag !== null || callerStackBytesFlag !== null) {
    if (target !== "linux-x86_64" && target !== "linux-aarch64") {
      return donePrep(usageError("--abi, --signature, and --caller-stack-bytes require linux-x86_64 or linux-aarch64"));
    }
    const csRes = parseNonNegIntFlag(callerStackBytesFlag, "caller-stack-bytes");
    if (!csRes.ok) return donePrep(csRes.result);
    const resolvedAbi = resolveForeignAbiContext({
      abi: effectiveProveAbiFlag,
      target,
      signature: signatureFlag,
      callerStackBytes: csRes.value ?? 0,
      profile,
      hasExplicitContract: parsedContract !== null,
    });
    if (resolvedAbi.ok === false) {
      return donePrep(usageError(resolvedAbi.message));
    }
    foreignAbiCtx = resolvedAbi.verifyCtx;
    effectiveAbiId = resolvedAbi.spec.id;
    effectiveSignatureId = resolvedAbi.signatureId;
    effectiveCallerStackBytes = resolvedAbi.callerStackBytes;
    if (resolvedAbi.verifyCtx.callerStack !== null && resolvedAbi.callerStackBytes > 0) {
      proveCallerStackWindow = {
        forbiddenPrefixBytes: resolvedAbi.verifyCtx.callerStack.forbiddenPrefixBytes,
        windowBytes: resolvedAbi.callerStackBytes,
        writable: resolvedAbi.spec.defaultCallerSlotAccess !== "ro_init" || resolvedAbi.spec.stackOnlyArgs,
      };
    }
    if (resolvedAbi.signatureId !== null) {
      defaultForeignBindings = defaultForeignProveBindings(resolvedAbi.spec.id, target, resolvedAbi.signatureId);
    }
  }

  if (
    isWasmTarget &&
    fpModelFlag === null &&
    ((parsedSpec.spec.fpEnv !== undefined && parsedSpec.spec.fpEnv !== null) ||
      parsedSpec.spec.params.some((p) => p.kind === "float") ||
      parsedSpec.spec.returns.some((r) => r.sort === "f32" || r.sort === "f64" || r.sort === "vec4f" || r.sort === "vec2d") ||
      parsedSpec.spec.folds.some((f) => f.elem === "f32le" || f.elem === "f64le"))
  ) {
    fpModel = "ieee";
  }
  // Hoare 1969 / Dafny: contracted entrypoints with non-empty spec.requires carry an explicit caller premise
  // and downgrade from unconditional PROVED to CONDITIONAL_PROVED at top-level ABI entrypoints.
  const callerPremisesReceipt: readonly string[] | null =
    contractText !== null && parsedSpec.spec.requires.length > 0 ? ["caller_spec_requires"] : null;

  let hints: ProofHints | null = null;
  let hintsSha256: string | null = null;
  if (hintsPath !== null && hintsPath.length > 0) {
    const hFile = readBoundedUtf8(hintsPath, "hints");
    if (!hFile.ok) return donePrep(hFile.result);
    const hRes = parseProofHints(hFile.text, parsedSpec.spec);
    if (!hRes.ok) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: hRes.code, message: hRes.message })));
    }
    if (hRes.hints.target !== targetRaw) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hints-target-mismatch", message: `hints target '${hRes.hints.target}' does not match --target '${targetRaw}'` })));
    }
    hints = hRes.hints;
    hintsSha256 = sha256Utf8(hFile.text);
  }

  let routineBytes: number[] = [];
  let imageBytes: readonly number[] = [];
  let sliceOffset = 0;
  let linkedImageSha256: string | null = null;
  if (resolvedElfSymbol !== null) {
    routineBytes = resolvedElfSymbol.codeBytes;
    imageBytes = [];
    sliceOffset = resolvedElfSymbol.fileOffset;
    linkedImageSha256 = resolvedElfSymbol.elfSha256;
  } else if (resolvedPeSymbol !== null && resolvedParsedPe !== null) {
    routineBytes = resolvedPeSymbol.bytes.slice();
    imageBytes = [];
    sliceOffset = resolvedPeSymbol.symbol.file_offset;
    linkedImageSha256 = resolvedParsedPe.pe_sha256;
  } else if (resolvedMachOSymbol !== null && resolvedParsedMachO !== null) {
    routineBytes = resolvedMachOSymbol.bytes.slice();
    imageBytes = [];
    sliceOffset = resolvedMachOSymbol.symbol.file_offset;
    linkedImageSha256 = resolvedParsedMachO.macho_sha256;
  } else if (isWasmTarget) {
    if (wasmPath !== null && wasmPath.length > 0) {
      const wf = readBoundedBytes(wasmPath, "wasm");
      if (!wf.ok) return donePrep(wf.result);
      routineBytes = wf.bytes;
      linkedImageSha256 = sha256BytesHex(wf.bytes);
    } else {
      let hexText: string;
      if (hexTextOverride !== undefined) {
        hexText = hexTextOverride;
      } else {
        const hf = readBoundedUtf8(hexPath as string, "hex");
        if (!hf.ok) return donePrep(hf.result);
        hexText = hf.text;
      }
      const ph = parseContiguousWasmHex(hexText);
      if (!ph.ok) return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hex-invalid", message: ph.error })));
      routineBytes = ph.bytes;
      linkedImageSha256 = sha256BytesHex(ph.bytes);
    }
  } else {
    let hexText: string;
    if (hexTextOverride !== undefined) {
      hexText = hexTextOverride;
    } else {
      const hexFile = readBoundedUtf8(hexPath as string, "hex");
      if (!hexFile.ok) return donePrep(hexFile.result);
      hexText = hexFile.text;
    }
    const parsedHex = parseHexWithGaps(hexText, hexPath as string);
    if (!parsedHex.ok) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hex-invalid", message: parsedHex.error })));
    }
    const offRes = parseNonNegIntFlag(flagValue(flags, "offset"), "offset");
    if (!offRes.ok) return donePrep(offRes.result);
    const lenRes = parseNonNegIntFlag(flagValue(flags, "length"), "length");
    if (!lenRes.ok) return donePrep(lenRes.result);

    const hexBytes = parsedHex.map.bytes;
    imageBytes = hexBytes;
    linkedImageSha256 = sha256BytesHex(hexBytes);
    const start = offRes.value ?? 0;
    const end = lenRes.value !== null ? start + lenRes.value : hexBytes.length;
    if (start > hexBytes.length || end > hexBytes.length || end <= start) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            code: "hex-range-invalid",
            message: `slice [${String(start)}, ${String(end)}) is outside hex image of ${String(hexBytes.length)} bytes`,
          }),
        ),
      );
    }
    sliceOffset = start;
    routineBytes = hexBytes.slice(start, end);
  }

  const solverRaw = flagValue(flags, "solver") ?? "auto";
  if (
    solverRaw !== "none" &&
    solverRaw !== "z3" &&
    solverRaw !== "bitwuzla" &&
    solverRaw !== "cvc5" &&
    solverRaw !== "portfolio" &&
    solverRaw !== "auto"
  ) {
    return { kind: "done", result: usageError("--solver must be one of none, z3, bitwuzla, cvc5, portfolio, auto") };
  }
  const solverChoice: SolverChoice = solverRaw;
  const crosscheckSolver = flags.some((f) => f.name === "crosscheck-solver");
  if (crosscheckSolver && solverChoice === "none") {
    return { kind: "done", result: usageError("--crosscheck-solver cannot be combined with --solver none") };
  }

  const timeoutRaw = flagValue(flags, "timeout-ms");
  let timeoutMs = 15_000;
  if (timeoutRaw !== null) {
    const parsedT = Number(timeoutRaw);
    if (!Number.isFinite(parsedT) || parsedT < 100 || parsedT > MAX_SOLVER_TIMEOUT_MS) {
      return { kind: "done", result: usageError(`--timeout-ms must be in [100, ${String(MAX_SOLVER_TIMEOUT_MS)}]`) };
    }
    timeoutMs = clampSolverTimeout(parsedT);
  }

  const rlimitRaw = flagValue(flags, "rlimit");
  let rlimit: number | null = null;
  if (rlimitRaw !== null) {
    if (!/^[0-9]+$/.test(rlimitRaw)) {
      return { kind: "done", result: usageError(`--rlimit must be an integer in [${String(MIN_SOLVER_RLIMIT)}, ${String(MAX_SOLVER_RLIMIT)}]`) };
    }
    const parsedR = Number(rlimitRaw);
    if (!Number.isSafeInteger(parsedR) || parsedR < MIN_SOLVER_RLIMIT || parsedR > MAX_SOLVER_RLIMIT) {
      return { kind: "done", result: usageError(`--rlimit must be an integer in [${String(MIN_SOLVER_RLIMIT)}, ${String(MAX_SOLVER_RLIMIT)}]`) };
    }
    rlimit = clampSolverRlimit(parsedR);
  }

  const seedRaw = flagValue(flags, "seed");
  let seed = DEFAULT_SOLVER_SEED;
  if (seedRaw !== null) {
    if (!/^[0-9]+$/.test(seedRaw)) {
      return { kind: "done", result: usageError(`--seed must be an integer in [0, ${String(MAX_SOLVER_SEED)}]`) };
    }
    const parsedSeed = Number(seedRaw);
    if (!Number.isSafeInteger(parsedSeed) || parsedSeed < 0 || parsedSeed > MAX_SOLVER_SEED) {
      return { kind: "done", result: usageError(`--seed must be an integer in [0, ${String(MAX_SOLVER_SEED)}]`) };
    }
    seed = normalizeSolverSeed(parsedSeed);
  }

  const jobsRaw = flagValue(flags, "jobs");
  let jobs = Math.min(Math.max(1, availableParallelism()), 8);
  if (jobsRaw !== null) {
    const parsedJ = Number(jobsRaw);
    if (!Number.isInteger(parsedJ) || parsedJ < 1 || parsedJ > 32) {
      return { kind: "done", result: usageError("--jobs must be an integer in [1, 32]") };
    }
    jobs = parsedJ;
  }
  const usePersistentZ3 = !flags.some((f) => f.name === "no-persistent-z3");
  const requireTrustedSolver = flags.some((f) => f.name === "require-trusted-solver");

  // Pre-attest solver binaries EARLY — before any `--callee` verification or `resolveSolverPlan`
  // spawns a subprocess (including `--version` probing). With `--require-trusted-solver` this must
  // run first, or a verified `--callee` (which recursively runs an SMT solver) could execute an
  // unpinned PATH binary before the trust check is reached.
  const preAttestChoice = (
    choice: SolverChoice,
    enforceTrusted: boolean,
  ): { ok: true } | { ok: false; code: string; message: string } => {
    if (choice === "none") return { ok: true };
    const untrustedMsg =
      "refusing to run or seal proof with unpinned PATH solver under --require-trusted-solver; pin solver binary path and sha256 in evaluator-owned ZEROLANG_SOLVER_CONFIG or ~/.zerolang/solvers.json";
    if ((choice === "z3" || choice === "bitwuzla" || choice === "cvc5") && !crosscheckSolver) {
      const att = attestSolverBinary(choice, null, null);
      if (att.error !== null) return { ok: false, code: "prove-solver-attestation-failed", message: att.error };
      if (enforceTrusted && !att.trusted) return { ok: false, code: "prove-untrusted-solver", message: untrustedMsg };
      return { ok: true };
    }
    const z3Pre = attestSolverBinary("z3", null, null);
    const bwPre = attestSolverBinary("bitwuzla", null, null);
    const cvc5Pre = attestSolverBinary("cvc5", null, null);
    const preErr = z3Pre.error ?? bwPre.error ?? cvc5Pre.error;
    if (preErr !== null) return { ok: false, code: "prove-solver-attestation-failed", message: preErr };
    if (enforceTrusted) {
      if (choice === "z3" || choice === "bitwuzla" || choice === "cvc5") {
        // Explicit primary + --crosscheck-solver: primary and at least one other solver must be pinned.
        const primaryTrusted =
          choice === "z3" ? z3Pre.trusted : choice === "bitwuzla" ? bwPre.trusted : cvc5Pre.trusted;
        const otherTrusted =
          choice === "z3"
            ? bwPre.trusted || cvc5Pre.trusted
            : choice === "bitwuzla"
              ? z3Pre.trusted || cvc5Pre.trusted
              : z3Pre.trusted || bwPre.trusted;
        if (!(primaryTrusted && otherTrusted)) {
          return { ok: false, code: "prove-untrusted-solver", message: untrustedMsg };
        }
      } else {
        const trustedCount = (z3Pre.trusted ? 1 : 0) + (bwPre.trusted ? 1 : 0) + (cvc5Pre.trusted ? 1 : 0);
        const needed = choice === "portfolio" || crosscheckSolver ? 2 : 1;
        if (trustedCount < needed) {
          return { ok: false, code: "prove-untrusted-solver", message: untrustedMsg };
        }
      }
    }
    return { ok: true };
  };

  if (requireTrustedSolver) {
    const earlyCheck = preAttestChoice(solverChoice, true);
    if (!earlyCheck.ok) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: earlyCheck.code,
            message: earlyCheck.message,
          }),
        ),
      );
    }
  }

  const emitDir = flagValue(flags, "emit-smt2");
  if (emitDir !== null && emitDir.length > 0) {
    try {
      const dstStat = lstatSync(emitDir);
      if (dstStat.isSymbolicLink() || !dstStat.isDirectory()) {
        return { kind: "done", result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-dir-invalid", message: `--emit-smt2 path must be a non-symlink directory: ${emitDir}` })) };
      }
    } catch {
      return { kind: "done", result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-dir-invalid", message: `--emit-smt2 directory does not exist: ${emitDir}` })) };
    }
  }

  const smtOnlyGate = flags.some((f) => f.name === "smt-only");
  const fragmentExitRaws = flagValues(flags, "fragment-exit");
  if ((smtOnlyGate || fragmentExitRaws.length > 0) && targetRaw !== "linux-x86_64" && targetRaw !== "linux-aarch64") {
    return donePrep(usageError("--smt-only and --fragment-exit are only supported for --target linux-x86_64 and linux-aarch64"));
  }
  if (smtOnlyGate && (parsedContract !== null || profileRaw !== null)) {
    return donePrep(usageError("--smt-only may not be combined with --contract or --profile"));
  }
  const fragmentExits: number[] = [];
  for (let i = 0; i < fragmentExitRaws.length; i++) {
    const off = parseSignedOffsetStr(fragmentExitRaws[i] as string);
    if (off === null) {
      return donePrep(usageError(`invalid --fragment-exit offset '${fragmentExitRaws[i] as string}'`));
    }
    fragmentExits.push(off);
  }

  const modeRaw = flagValue(flags, "mode") ?? "full";
  if (modeRaw !== "full" && modeRaw !== "functional" && modeRaw !== "side-channel") {
    return donePrep(usageError("--mode must be one of full, functional, side-channel"));
  }
  const proofMode: "full" | "functional" | "side-channel" = modeRaw;

  if (!isProveFunctionalSupportedProfile(profile.id) && proofMode !== "side-channel") {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "profile-verify-only",
          profile: profile.id,
          scope: profileScope(profile.id),
          project_and_prove_supported: false,
          message: `profile ${profile.id} is verify-only and is not supported for --mode ${proofMode} (use --mode side-channel for constant-time checks)`,
        }),
      ),
    );
  }

  const defaultCtModel: CtModelId =
    target === "wasm64-threads"
      ? "wasm64-threads-ct-v1"
      : target === "wasm32-threads"
        ? "wasm32-threads-ct-v1"
        : target === "wasm64"
          ? "wasm64-ct-v1"
          : target === "wasm32"
            ? "wasm32-ct-v1"
            : target === "linux-aarch64"
              ? "aarch64-dit-v1"
              : "x86_64-doitm-v1";
  const ctModelRaw = flagValue(flags, "ct-model") ?? defaultCtModel;
  if (!isCtModelId(ctModelRaw)) {
    return donePrep(usageError("--ct-model must be one of " + PROVE_CT_MODEL_IDS.join(", ")));
  }
  const ctModel: CtModelId = ctModelRaw;
  const isWasm32Model = ctModel === "wasm32-ct-v1" || ctModel === "wasm32-ct-strict-v1";
  const isWasm64Model = ctModel === "wasm64-ct-v1" || ctModel === "wasm64-ct-strict-v1";
  const isWasm32ThreadsModel = ctModel === "wasm32-threads-ct-v1";
  const isWasm64ThreadsModel = ctModel === "wasm64-threads-ct-v1";
  if (target === "wasm32" && !isWasm32Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is not valid for --target wasm32 (use wasm32-ct-v1 or wasm32-ct-strict-v1)`));
  }
  if (target !== "wasm32" && isWasm32Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is only valid for --target wasm32`));
  }
  if (target === "wasm64" && !isWasm64Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is not valid for --target wasm64 (use wasm64-ct-v1 or wasm64-ct-strict-v1)`));
  }
  if (target !== "wasm64" && isWasm64Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is only valid for --target wasm64`));
  }
  if (target === "wasm32-threads" && !isWasm32ThreadsModel) {
    return donePrep(usageError(`--ct-model '${ctModel}' is not valid for --target wasm32-threads (use wasm32-threads-ct-v1)`));
  }
  if (target !== "wasm32-threads" && isWasm32ThreadsModel) {
    return donePrep(usageError(`--ct-model '${ctModel}' is only valid for --target wasm32-threads`));
  }
  if (target === "wasm64-threads" && !isWasm64ThreadsModel) {
    return donePrep(usageError(`--ct-model '${ctModel}' is not valid for --target wasm64-threads (use wasm64-threads-ct-v1)`));
  }
  if (target !== "wasm64-threads" && isWasm64ThreadsModel) {
    return donePrep(usageError(`--ct-model '${ctModel}' is only valid for --target wasm64-threads`));
  }
  const isArm64Model = ctModel === "aarch64-dit-v1" || ctModel === "aarch64-dit-v2";
  if (target === "linux-aarch64" && !isArm64Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is not valid for --target linux-aarch64 (use aarch64-dit-v1 or aarch64-dit-v2)`));
  }
  if (target !== "linux-aarch64" && isArm64Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is only valid for --target linux-aarch64`));
  }

  const contractSha256 = contractText !== null ? sha256Utf8(contractText) : null;

  const hasSecrets = (parsedSpec.spec.secrets ?? null) !== null;

  if (proofMode === "side-channel" && !hasSecrets) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-no-secrets-declared",
          message: "--mode side-channel requires a 'secrets' block in spec.json",
        }),
      ),
    );
  }
  let standaloneCtContract: RoutineContract | null = null;
  let standaloneCtSpec: RoutineSpec | null = null;
  let callerDisjointnessAssumed = false;
  if (hasSecrets && proofMode !== "functional") {
    if (!isProofTarget(targetRaw)) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-unsupported-target",
            message: `side-channel proofs currently support --target linux-x86_64, linux-aarch64, wasm32, and wasm64, got '${targetRaw}'`,
          }),
        ),
      );
    }
    if ((targetRaw === "linux-x86_64" || targetRaw === "linux-aarch64") && parsedContract === null) {
      // Spec-only standalone native CT: derive ABI and pointer region views strictly from `spec.json`
      // only (zero input from untrusted `proof.json` hints) and mandate `caller_disjointness_assumed`
      // as a `CONDITIONAL_PROVED` premise.
      const derived = buildStandaloneNativeCtView(parsedSpec.spec, targetRaw, profile, routineBytes);
      if (!derived.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "ERROR",
              code: "prove-contract-required",
              message: derived.message,
            }),
          ),
        );
      }
      standaloneCtContract = derived.contract;
      standaloneCtSpec = derived.spec;
      callerDisjointnessAssumed = true;
    }
  }

  let standaloneRodata: { codeVa: number; roVa: number; bytes: readonly number[]; sha256: string } | null = null;
  if (rodataHexFlag !== null || rodataVaFlag !== null || codeVaFlag !== null) {
    if (isWasmTarget) {
      return donePrep(usageError("--rodata-hex, --rodata-va, and --code-va require linux-x86_64 or linux-aarch64"));
    }
    if (resolvedElfSymbol !== null || resolvedPeSymbol !== null || resolvedMachOSymbol !== null) {
      return donePrep(usageError("--rodata-hex, --rodata-va, and --code-va cannot be used with --elf/--pe/--macho; read-only regions come from the container"));
    }
    if (parsedContract !== null && parsedContract.rodata !== null) {
      return donePrep(usageError("--rodata-hex, --rodata-va, and --code-va cannot be combined with a contract that already declares rodata"));
    }
    if (rodataHexFlag === null || rodataVaFlag === null) {
      return donePrep(usageError("standalone rodata requires both --rodata-hex and --rodata-va"));
    }
    const roParsed = parseHexSource(rodataHexFlag);
    if (!roParsed.ok) {
      return donePrep(usageError(`invalid --rodata-hex: ${roParsed.error.message}`));
    }
    const parseVa = (raw: string): number | null => {
      const s = raw.trim();
      let n = NaN;
      if (/^0x[0-9a-fA-F]+$/.test(s)) n = parseInt(s.slice(2), 16);
      else if (/^[0-9]+$/.test(s)) n = Number(s);
      return Number.isSafeInteger(n) && n >= 0 ? n : null;
    };
    const roVa = parseVa(rodataVaFlag);
    if (roVa === null) {
      return donePrep(usageError(`invalid --rodata-va value: ${rodataVaFlag}`));
    }
    const cVa = codeVaFlag !== null ? parseVa(codeVaFlag) : 0;
    if (cVa === null) {
      return donePrep(usageError(`invalid --code-va value: ${codeVaFlag}`));
    }
    const roCheck = validateRoRegionsAgainstCode(cVa, routineBytes, [{ va: roVa, bytes: roParsed.source.bytes }]);
    if (!roCheck.ok) {
      return donePrep(
        jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: roCheck.code, message: roCheck.message })),
      );
    }
    standaloneRodata = {
      codeVa: cVa,
      roVa,
      bytes: roParsed.source.bytes,
      sha256: sha256BytesHex(roParsed.source.bytes),
    };
  }

  const elfJumpTableCtx: JumpTableContext | null =
    resolvedElfSymbol !== null
      ? {
          codeVa: resolvedElfSymbol.vaddr,
          roRegions: resolvedElfSymbol.roRegions,
          isPie: resolvedElfSymbol.elfType === "ET_DYN",
        }
      : standaloneRodata !== null
        ? {
            codeVa: standaloneRodata.codeVa,
            roRegions: [{ va: standaloneRodata.roVa, bytes: standaloneRodata.bytes }],
            isPie: false,
          }
        : null;

  let sideChannelOk: SideChannelSuccess | null = null;
  if (isWasmTarget) {
    if (hasSecrets && proofMode !== "functional") {
      const isWasm64 = target === "wasm64" || target === "wasm64-threads";
      const wasmLeafProfile = isWasmThreadsTarget
        ? (isWasm64 ? WASM64_THREADS_PROFILE : WASM32_THREADS_PROFILE)
        : (isWasm64 ? WASM64_BROWSER_PROFILE : WASM32_SIMD_PROFILE);
      if (!isWasmThreadsTarget) {
        const decWasm = decodeWasmModule(routineBytes, { simd: true, memory64: isWasm64, features: wasmFeatures });
        let resolvedWasmSelector: string | number = funcSelector as string;
        if (decWasm.ok) {
          const resFunc = resolveWasmFuncBody(decWasm.module, funcSelector as string);
          if (!resFunc.ok) {
            return donePrep(
              jsonOut(
                EXIT_REFUSED,
                JSON.stringify({
                  ok: false,
                  verdict: "ERROR",
                  code: "prove-func-not-found",
                  proof_mode: proofMode,
                  profile: wasmLeafProfile.id,
                  message: resFunc.message,
                }),
              ),
            );
          }
          resolvedWasmSelector = resFunc.funcIndex;
        }
        const wasmLeafCheck = verifyWasmModuleLeaf(routineBytes, {
          profile: wasmLeafProfile,
          funcSelector: resolvedWasmSelector,
          features: wasmFeatures,
        });
        if (!wasmLeafCheck.ok) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: wasmLeafCheck.code,
                profile: wasmLeafProfile.id,
                offset: wasmLeafCheck.offset,
                bytes_hex: wasmLeafCheck.bytesHex,
                violated_invariant: wasmLeafCheck.violatedInvariant,
                message: wasmLeafCheck.message,
              }),
            ),
          );
        }
      }
      const scRes = isWasmThreadsTarget
        ? (isWasm64
            ? verifySideChannelWasm64Threads(
                routineBytes,
                funcSelector as string,
                parsedSpec.spec,
                hints,
                ctModel as WasmThreadsCtModelId,
                wasmFeatures,
              )
            : verifySideChannelWasm32Threads(
                routineBytes,
                funcSelector as string,
                parsedSpec.spec,
                hints,
                ctModel as WasmThreadsCtModelId,
                wasmFeatures,
              ))
        : isWasm64
          ? verifySideChannelWasm64(
              routineBytes,
              funcSelector as string,
              parsedSpec.spec,
              hints,
              ctModel as Wasm64CtModelId,
              wasmFeatures,
            )
          : verifySideChannelWasm32(
              routineBytes,
              funcSelector as string,
              parsedSpec.spec,
              hints,
              ctModel as Wasm32CtModelId,
              wasmFeatures,
            );
      if (!scRes.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "SIDE_CHANNEL_FAILED",
              code: scRes.code,
              proof_mode: proofMode,
              profile: wasmLeafProfile.id,
              contract_sha256: contractSha256,
              offset: scRes.offset,
              bytes_hex: scRes.bytesHex,
              op_name: scRes.opName,
              violated_invariant: scRes.violatedInvariant,
              detail: scRes.detail,
              message: scRes.message,
              side_channel: {
                checked: true,
                ok: false,
                model: ctModel,
                host_jit_erasure_unverified: true,
                secret_erasure: "failed",
              },
            }),
          ),
        );
      }
      sideChannelOk = scRes;
    }
  } else {
    if (!smtOnlyGate) {
      const effectiveLeafContract = parsedContract ?? standaloneCtContract;
      const leafCheck = verifyLeafWithStates(
        routineBytes,
        profile,
        null,
        effectiveLeafContract,
        null,
        undefined,
        null,
        elfJumpTableCtx,
        foreignAbiCtx,
      );
      if (!leafCheck.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: leafCheck.result.code,
              profile: profile.id,
              offset: leafCheck.result.offset,
              bytes_hex: leafCheck.result.bytesHex,
              violated_invariant: leafCheck.result.violatedInvariant,
              message: leafCheck.result.message,
            }),
          ),
        );
      }
      if (hasSecrets && proofMode !== "functional") {
        // Standalone native CT ignores untrusted `proof.json` hints completely (`null`).
        const ctSpec = standaloneCtSpec ?? parsedSpec.spec;
        const ctHints = callerDisjointnessAssumed ? null : hints;
        const scRes =
          targetRaw === "linux-aarch64"
            ? verifySideChannelArm64(
                leafCheck.insns,
                leafCheck.states,
                ctSpec,
                effectiveLeafContract as RoutineContract,
                ctHints,
                profile,
                ctModel as Arm64CtModelId,
              )
            : verifySideChannelX64(
                leafCheck.insns,
                leafCheck.states,
                ctSpec,
                effectiveLeafContract as RoutineContract,
                ctHints,
                profile,
                ctModel,
              );
        if (!scRes.ok) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "SIDE_CHANNEL_FAILED",
                code: scRes.code,
                proof_mode: proofMode,
                profile: profile.id,
                contract_sha256: contractSha256,
                offset: scRes.offset,
                bytes_hex: scRes.bytesHex,
                op_name: scRes.opName,
                violated_invariant: scRes.violatedInvariant,
                detail: scRes.detail,
                message: scRes.message,
                side_channel: {
                  checked: true,
                  ok: false,
                  model: ctModel,
                  secret_erasure: "failed",
                },
              }),
            ),
          );
        }
        sideChannelOk = scRes;
      }
    } else if (targetRaw === "linux-aarch64") {
      if (routineBytes.length === 0 || routineBytes.length > 65536) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: "capacity-overflow",
              profile: "smt-only",
              message: `routine length ${String(routineBytes.length)} bytes is outside [1, 65536]`,
            }),
          ),
        );
      }
      const decCheck = decodeArm64Leaf(routineBytes);
      if (!decCheck.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: "decode-error",
              profile: "smt-only",
              offset: decCheck.offset,
              message: decCheck.message,
            }),
          ),
        );
      }
      for (let i = 0; i < decCheck.insns.length; i++) {
        const di = decCheck.insns[i] as (typeof decCheck.insns)[number];
        const refsX18 =
          (di.dstReg !== null && arm64NormalizeReg(di.dstReg) === "x18") ||
          (di.srcReg !== null && arm64NormalizeReg(di.srcReg) === "x18") ||
          di.readsRegs.some((r) => arm64NormalizeReg(r) === "x18") ||
          di.writesRegs.some((r) => arm64NormalizeReg(r) === "x18");
        if (refsX18) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: "opcode-not-allowed",
                profile: "smt-only",
                offset: di.offset,
                message: `${di.opName} references forbidden platform register x18 under --smt-only`,
              }),
            ),
          );
        }
        if (
          di.opClass === "syscall" ||
          di.opClass === "atomic" ||
          di.opClass === "sysreg" ||
          ((di.opClass === "adr" || di.opClass === "jmp_indirect") && elfJumpTableCtx === null)
        ) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: "opcode-not-allowed",
                profile: "smt-only",
                offset: di.offset,
                message: `${di.opName} is forbidden under --smt-only`,
              }),
            ),
          );
        }
        if (di.opClass === "ret") {
          const named = di.srcReg !== null && di.srcReg !== "" ? di.srcReg : (di.readsRegs[0] ?? "x30");
          if (arm64NormalizeReg(named) !== "x30") {
            return donePrep(
              jsonOut(
                EXIT_REFUSED,
                JSON.stringify({
                  ok: false,
                  verdict: "VERIFY_FAILED",
                  code: "prove-verify-failed",
                  verify_code: "opcode-not-allowed",
                  profile: "smt-only",
                  offset: di.offset,
                  message: `ret ${named}: only ret via x30 is allowed under --smt-only`,
                }),
              ),
            );
          }
        }
      }
    } else {
      const FORBIDDEN_SMT_ONLY_OPS = new Set<string>(["syscall", "cld", "std", "ud2", "hlt", "cli", "sti", "int", "int3", "sysenter", "sysexit"]);
      if (routineBytes.length === 0 || routineBytes.length > 65536) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: "capacity-overflow",
              profile: "smt-only",
              message: `routine length ${String(routineBytes.length)} bytes is outside [1, 65536]`,
            }),
          ),
        );
      }
      const decCheck = decodeReachableX64(routineBytes);
      if (!decCheck.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: "decode-error",
              profile: "smt-only",
              offset: decCheck.offset,
              message: decCheck.message,
            }),
          ),
        );
      }
      for (let i = 0; i < decCheck.insns.length; i++) {
        const di = decCheck.insns[i] as (typeof decCheck.insns)[number];
        const commonRefusal = commonProfileRefusal(di, "smt-only");
        if (commonRefusal !== null && commonRefusal.ok === false) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: commonRefusal.code,
                profile: "smt-only",
                offset: di.offset,
                message: commonRefusal.message,
              }),
            ),
          );
        }
        if (FORBIDDEN_SMT_ONLY_OPS.has(di.opName) || di.lockPrefix) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: "opcode-not-allowed",
                profile: "smt-only",
                offset: di.offset,
                message: `${di.opName} is forbidden under --smt-only`,
              }),
            ),
          );
        }
      }
    }
  }

  const spec = parsedSpec.spec;
  const specSecrets = spec.secrets ?? null;
  const specSha256 = sha256Utf8(specFile.text);

  function buildSideChannelReceipt(erasureStatus: SecretErasureStatus): SideChannelReceipt {
    if (specSecrets === null) {
      return { checked: false };
    }
    if (proofMode === "functional") {
      return { checked: false, skipped_by_mode: true };
    }
    if (sideChannelOk === null) {
      return { checked: false };
    }
    if (sideChannelOk.hostJitErasureUnverified === true) {
      return {
        checked: true,
        ok: erasureStatus === "proved",
        model: sideChannelOk.model,
        assumed_cpu_feature: sideChannelOk.assumedCpuFeature,
        cpu_timing_mode_attested: false,
        host_jit_erasure_unverified: true,
        latency_table_sha256: sideChannelOk.latencyTableSha256,
        transfer_tables_sha256: sideChannelOk.transferTablesSha256,
        constant_time: true,
        secret_erasure: erasureStatus,
        declassified: sideChannelOk.declassified,
        erased_regs_checked: sideChannelOk.erasedRegsChecked,
        erased_stack_bytes: sideChannelOk.erasedStackBytes,
        erased_memory_spans: sideChannelOk.erasedMemorySpans,
      };
    }
    const doitmRev = sideChannelOk.doitmListRevision ?? null;
    if (doitmRev !== null) {
      return {
        checked: true,
        ok: erasureStatus === "proved",
        model: sideChannelOk.model,
        assumed_cpu_feature: sideChannelOk.assumedCpuFeature,
        doitm_list_revision: doitmRev,
        cpu_timing_mode_attested: false,
        latency_table_sha256: sideChannelOk.latencyTableSha256,
        transfer_tables_sha256: sideChannelOk.transferTablesSha256,
        constant_time: true,
        secret_erasure: erasureStatus,
        declassified: sideChannelOk.declassified,
        erased_regs_checked: sideChannelOk.erasedRegsChecked,
        erased_stack_bytes: sideChannelOk.erasedStackBytes,
        erased_memory_spans: sideChannelOk.erasedMemorySpans,
      };
    }
    return {
      checked: true,
      ok: erasureStatus === "proved",
      model: sideChannelOk.model,
      assumed_cpu_feature: sideChannelOk.assumedCpuFeature,
      cpu_timing_mode_attested: false,
      latency_table_sha256: sideChannelOk.latencyTableSha256,
      transfer_tables_sha256: sideChannelOk.transferTablesSha256,
      constant_time: true,
      secret_erasure: erasureStatus,
      declassified: sideChannelOk.declassified,
      erased_regs_checked: sideChannelOk.erasedRegsChecked,
      erased_stack_bytes: sideChannelOk.erasedStackBytes,
      erased_memory_spans: sideChannelOk.erasedMemorySpans,
    };
  }

  // Side-channel-only mode with zero Tier-2 SMT erasure obligations needs no SMT solver,
  // unless the caller explicitly passed `--solver none` (which must never exit 0 as a proof).
  if (proofMode === "side-channel" && sideChannelOk !== null && sideChannelOk.tier2EraseObligations.length === 0) {
    if (solverChoice === "none") {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "UNPROVED",
            code: "prove-no-solver",
            proof_mode: proofMode,
            profile: profile.id,
            message: "no SMT solver ran (--solver none); refusing to emit a passing proof receipt",
            hint: SOLVER_INSTALL_HINT,
          }),
        ),
      );
    }
    const codeHashBuf = Buffer.alloc(routineBytes.length);
    for (let i = 0; i < routineBytes.length; i++) codeHashBuf[i] = routineBytes[i] as number;
    const codeSha = "sha256:" + createHash("sha256").update(codeHashBuf).digest("hex");
    const emptyVcSetSha = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const scReceipt = buildSideChannelReceipt("proved");
    const emptyVcs: string[] = [];
    const emptyQueries: SolvedQueryRecord[] = [];
    const emptyCrosscheck: CrosscheckSummary = { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 };
    const rodataObjSc = parsedContract !== null ? parsedContract.rodata : null;
    const codeVaSc: number | null = standaloneRodata !== null ? standaloneRodata.codeVa : null;
    const rodataVaSc: number | null = standaloneRodata !== null ? standaloneRodata.roVa : null;
    const rodataOffsetSc: number | null =
      rodataObjSc !== null ? Math.ceil(routineBytes.length / Math.max(1, rodataObjSc.align)) * Math.max(1, rodataObjSc.align) : null;
    const rodataBytesSc: number | null = rodataObjSc !== null ? rodataObjSc.bytes : (standaloneRodata !== null ? standaloneRodata.bytes.length : null);
    const rodataShaSc: string | null = rodataObjSc !== null ? rodataObjSc.sha256 : (standaloneRodata !== null ? standaloneRodata.sha256 : null);
    const elfSegmentAlignSc: number | null = rodataObjSc !== null ? Math.max(16, rodataObjSc.align) : null;
    let scWasmFuncIdx: number | null = null;
    if (isWasmTarget && funcSelector !== null) {
      const decScWasm = decodeWasmModule(routineBytes, {
        simd: true,
        memory64: target === "wasm64" || target === "wasm64-threads",
        threads: isWasmThreadsTarget,
        features: wasmFeatures,
      });
      if (decScWasm.ok) {
        const resScFunc = resolveWasmFuncBody(decScWasm.module, funcSelector);
        if (resScFunc.ok) scWasmFuncIdx = resScFunc.funcIndex;
      }
      if (scWasmFuncIdx === null && /^\d+$/.test(funcSelector)) {
        scWasmFuncIdx = parseInt(funcSelector, 10);
      }
    }
    const scSubject = buildProofSubject({
      codeSha256: codeSha,
      linkedImageSha256,
      sliceOffset,
      sliceLength: routineBytes.length,
      wasmFuncIndex: scWasmFuncIdx,
      fragmentExits,
    });
    const scPathCoverage = routineOnlyPathCoverage();
    const scLowering = "static-taint-v1";
    const scVerdict = callerDisjointnessAssumed ? "CONDITIONAL_PROVED" : "SIDE_CHANNEL_PROVED";
    const scAssumptionLedger = buildProofAssumptionLedger({
      target,
      sideChannelChecked: true,
      fpModel: null,
      callerDisjointnessAssumed,
    });
    const scBindingsSha256 = computeBindingsSha256(hints);
    const scSeal = trySealProofReceipt(buildProofSealPayload({
      schema: PROOF_RECEIPT_SCHEMA,
      lowering: scLowering,
      ir_schema: null,
      ok: true,
      verdict: scVerdict,
      target,
      proof_mode: proofMode,
      profile: profile.id,
      abi: null,
      resolved_bindings: null,
      fp_env: null,
      caller_stack_window: null,
      code_sha256: codeSha,
      code_va: codeVaSc,
      rodata_va: rodataVaSc,
      rodata_bytes: rodataBytesSc,
      rodata_pie: null,
      rodata_sha256: rodataShaSc,
      contract_sha256: contractSha256,
      spec_sha256: specSha256,
      hints_sha256: hintsSha256,
      bindings_sha256: scBindingsSha256,
      vc_set_sha256: emptyVcSetSha,
      solved_query_set_sha256: null,
      solver: "not_applicable",
      solver_version: null,
      solver_mode: "not_applicable",
      solver_binary_sha256: null,
      solver_trusted: false,
      solver_provenance: "not_applicable",
      secondary_solver: null,
      secondary_solver_version: null,
      crosscheck: null,
      rlimit: null,
      side_channel: scReceipt,
      subject: scSubject,
      path_coverage: scPathCoverage,
      threads: null,
      assumed_callees: null,
      caller_premises: null,
      assumption_ledger: scAssumptionLedger,
    }));
    const payload =
      profileScope(profile.id) === "verify-only"
        ? JSON.stringify({
            schema: PROOF_RECEIPT_SCHEMA,
            lowering: scLowering,
            ir_schema: null,
            ok: true,
            verdict: scVerdict,
            target,
            code: "ok",
            proof_mode: proofMode,
            profile: profile.id,
            scope: "verify-only",
            project_and_prove_supported: false,
            code_bytes: routineBytes.length,
            insn_count: 0,
            code_sha256: codeSha,
            code_va: codeVaSc,
            rodata_va: rodataVaSc,
            rodata_offset: rodataOffsetSc,
            rodata_bytes: rodataBytesSc,
            rodata_sha256: rodataShaSc,
            elf_segment_align: elfSegmentAlignSc,
            contract_sha256: contractSha256,
            spec_sha256: specSha256,
            hints_sha256: hintsSha256,
            bindings_sha256: scBindingsSha256,
            vc_set_sha256: emptyVcSetSha,
            solved_query_set_sha256: null,
            solver: "not_applicable",
            solver_version: null,
            solver_mode: "not_applicable",
            solver_binary_sha256: null,
            solver_trusted: false,
            solver_provenance: "not_applicable",
            secondary_solver: null,
            secondary_solver_version: null,
            crosscheck: emptyCrosscheck,
            rlimit: null,
            counterexample: null,
            vcs: emptyVcs,
            solved_queries: emptyQueries,
            side_channel: scReceipt,
            subject: scSubject,
            path_coverage: scPathCoverage,
            assumption_ledger: scAssumptionLedger,
            seal: scSeal,
          })
        : JSON.stringify({
            schema: PROOF_RECEIPT_SCHEMA,
            lowering: scLowering,
            ir_schema: null,
            ok: true,
            verdict: scVerdict,
            target,
            code: "ok",
            proof_mode: proofMode,
            profile: profile.id,
            code_bytes: routineBytes.length,
            insn_count: 0,
            code_sha256: codeSha,
            code_va: codeVaSc,
            rodata_va: rodataVaSc,
            rodata_offset: rodataOffsetSc,
            rodata_bytes: rodataBytesSc,
            rodata_sha256: rodataShaSc,
            elf_segment_align: elfSegmentAlignSc,
            contract_sha256: contractSha256,
            spec_sha256: specSha256,
            hints_sha256: hintsSha256,
            bindings_sha256: scBindingsSha256,
            vc_set_sha256: emptyVcSetSha,
            solved_query_set_sha256: null,
            solver: "not_applicable",
            solver_version: null,
            solver_mode: "not_applicable",
            solver_binary_sha256: null,
            solver_trusted: false,
            solver_provenance: "not_applicable",
            secondary_solver: null,
            secondary_solver_version: null,
            crosscheck: emptyCrosscheck,
            rlimit: null,
            counterexample: null,
            vcs: emptyVcs,
            solved_queries: emptyQueries,
            side_channel: scReceipt,
            subject: scSubject,
            path_coverage: scPathCoverage,
            assumption_ledger: scAssumptionLedger,
            seal: scSeal,
          });
    return donePrep(jsonOut(EXIT_OK, payload));
  }

  const calleeArgs = flagValues(flags, "callee");
  const calleeTailArgs = flagValues(flags, "callee-tail");
  const calleeKeyPath = flagValue(flags, "callee-key");
  const calleeBaseOffset =
    resolvedElfSymbol !== null
      ? resolvedElfSymbol.vaddr
      : resolvedPeSymbol !== null
        ? resolvedPeSymbol.symbol.vaddr
        : resolvedMachOSymbol !== null
          ? resolvedMachOSymbol.symbol.vaddr
          : sliceOffset;
  const calleeEvidence: SolvedQueryRecord[] = [];
  const assumedCalleesList: AssumedCalleeReceipt[] = [];
  const calleeLedgerSink: ProofAssumptionEntry[] = [];
  const calleeReceiptDigestsSink: string[] = [];
  const expectedCalleeLowering =
    target === "wasm64"
      ? "wasm64-v1"
      : target === "wasm32"
        ? "wasm32-v1"
        : target === "linux-aarch64"
          ? "arm64-v1"
          : "x64-ir-v1";
  const expectedCalleeIrSchema = target === "linux-x86_64" ? "zerolang-ir-x64-v1" : null;
  const callerRodataSha256 =
    parsedContract !== null && parsedContract.rodata !== null ? parsedContract.rodata.sha256 : null;
  const callerHasAssumedCallee = calleeArgs.some((a) => a.startsWith("assume:"));
  const calleeReceiptPolicy: CalleeReceiptPolicyContext = {
    keyPath: calleeKeyPath,
    expectedLowering: expectedCalleeLowering,
    expectedIrSchema: expectedCalleeIrSchema,
    expectedAbiId: effectiveAbiId,
    expectedRodataSha256: callerRodataSha256,
    callerIsConditional: callerHasAssumedCallee || isConditionalConcurrencyModel(concurrencyModel),
    requireTrustedSolver,
    crosscheckSolver,
    fpModel,
    ledgerSink: calleeLedgerSink,
    receiptDigestsSink: calleeReceiptDigestsSink,
  };
  if (calleeTailArgs.length > 0 && isWasmTarget) {
    return donePrep(usageError("--callee-tail is not supported for WebAssembly targets"));
  }
  if (calleeArgs.length > 0 && isWasmThreadsTarget) {
    return donePrep(usageError("--callee is not supported for WebAssembly threads targets"));
  }
  let anyNativeCalleeFpEnvDependent = false;
  if (calleeArgs.length > 0 && (target === "wasm32" || target === "wasm64")) {
    const decCaller = decodeWasmModule(routineBytes, { simd: true, memory64: target === "wasm64" });
    if (!decCaller.ok) {
      return donePrep(
        jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-decode-failed", message: decCaller.message })),
      );
    }
    const callerResolved = resolveWasmFuncBody(decCaller.module, funcSelector as string);
    if (!callerResolved.ok) {
      return donePrep(
        jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-func-not-found", message: callerResolved.message })),
      );
    }
    const wasmCallees: WasmCalleeSummaryHint[] = [];
    const seenCalleeIdx = new Set<number>();
    for (let i = 0; i < calleeArgs.length; i++) {
      const sub = proveOrAssumeWasmCallee(
        target,
        routineBytes,
        callerResolved.funcIndex,
        calleeArgs[i] as string,
        solverChoice,
        timeoutMs,
        0,
        calleeEvidence,
        assumedCalleesList,
        wasmCallees,
        new Set<number>([callerResolved.funcIndex]),
        calleeReceiptPolicy,
      );
      if (!sub.ok) return donePrep(sub.result);
      if (seenCalleeIdx.has(sub.summary.funcIndex)) {
        return donePrep(
          usageError(`duplicate --callee summary for wasm function ${String(sub.summary.funcIndex)}`),
        );
      }
      seenCalleeIdx.add(sub.summary.funcIndex);
      wasmCallees.push(sub.summary);
    }
    if (wasmCallees.length > 0) {
      hints =
        hints !== null
          ? { ...hints, wasmCalleeSummaries: wasmCallees }
          : {
              schema: "zerolang-proof-hints-v1",
              target,
              regBindings: [],
              retBindings: [],
              invariants: [],
              wasmCalleeSummaries: wasmCallees,
            };
    }
  } else if (calleeArgs.length > 0 || calleeTailArgs.length > 0) {
    if (target !== "linux-x86_64" && target !== "linux-aarch64") {
      return donePrep(usageError(`--callee and --callee-tail are supported only on linux-x86_64, linux-aarch64, wasm32, and wasm64 (got ${target})`));
    }
    const calleeArch: CalleeTargetArch = target;
    const verifiedCallees: CalleeSummaryHint[] = [];
    const priorNativeCallees: { absOffset: number; summary: CalleeSummaryHint; fpEnvDependent: boolean }[] = [];
    for (let i = 0; i < calleeArgs.length; i++) {
      const sub = proveVerifiedCallee(
        parsedSpec.spec,
        hints,
        imageBytes,
        calleeBaseOffset,
        calleeArgs[i] as string,
        false,
        solverChoice,
        timeoutMs,
        0,
        calleeEvidence,
        elfCalleeCtx,
        calleeArch,
        new Set<number>([calleeBaseOffset]),
        calleeReceiptPolicy,
        priorNativeCallees,
      );
      if (!sub.ok) return donePrep(sub.result);
      if (sub.fpEnvDependent) anyNativeCalleeFpEnvDependent = true;
      verifiedCallees.push(sub.summary);
      priorNativeCallees.push({
        absOffset: calleeBaseOffset + sub.summary.target,
        summary: sub.summary,
        fpEnvDependent: sub.fpEnvDependent,
      });
    }
    for (let i = 0; i < calleeTailArgs.length; i++) {
      const sub = proveVerifiedCallee(
        parsedSpec.spec,
        hints,
        imageBytes,
        calleeBaseOffset,
        calleeTailArgs[i] as string,
        true,
        solverChoice,
        timeoutMs,
        0,
        calleeEvidence,
        elfCalleeCtx,
        calleeArch,
        new Set<number>([calleeBaseOffset]),
        calleeReceiptPolicy,
        priorNativeCallees,
      );
      if (!sub.ok) return donePrep(sub.result);
      if (sub.fpEnvDependent) anyNativeCalleeFpEnvDependent = true;
      verifiedCallees.push(sub.summary);
      priorNativeCallees.push({
        absOffset: calleeBaseOffset + sub.summary.target,
        summary: sub.summary,
        fpEnvDependent: sub.fpEnvDependent,
      });
    }
    if (verifiedCallees.length > 0) {
      hints =
        hints !== null
          ? { ...hints, calleeSummaries: verifiedCallees }
          : {
              schema: "zerolang-proof-hints-v1",
              target: calleeArch,
              regBindings: [],
              retBindings: [],
              invariants: [],
              calleeSummaries: verifiedCallees,
            };
    }
  }

  if (foreignAbiCtx !== null && (target === "linux-x86_64" || target === "linux-aarch64")) {
    const baseHints: ProofHints =
      hints !== null
        ? {
            ...hints,
            regBindings: hints.regBindings.slice(),
            retBindings: hints.retBindings.slice(),
          }
        : {
            schema: "zerolang-proof-hints-v1",
            target,
            regBindings: [],
            retBindings: [],
            invariants: [],
          };
    const boundParams = new Set<string>();
    for (let i = 0; i < baseHints.regBindings.length; i++) {
      boundParams.add((baseHints.regBindings[i] as { param: string }).param);
    }
    const isNonDefaultForeignAbi =
      effectiveAbiId !== "zerolang-leaf-v1" && effectiveAbiId !== "sysv" && effectiveAbiId !== "aapcs64";
    for (let i = 0; i < parsedSpec.spec.params.length; i++) {
      const sp = parsedSpec.spec.params[i] as { name: string; abiReg?: string };
      if (boundParams.has(sp.name) || sp.abiReg !== undefined) continue;
      if (defaultForeignBindings !== null && i < defaultForeignBindings.paramLocs.length) {
        const defaultLoc = defaultForeignBindings.paramLocs[i] as string;
        baseHints.regBindings.push({ param: sp.name, reg: defaultLoc });
        boundParams.add(sp.name);
      } else if (defaultForeignBindings !== null || isNonDefaultForeignAbi) {
        const sigDesc =
          effectiveSignatureId !== null
            ? `foreign signature '${effectiveSignatureId}' (${String(defaultForeignBindings?.paramLocs.length ?? 0)} positional inputs) under --abi '${effectiveAbiId}'`
            : `--abi '${effectiveAbiId}'`;
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "ERROR",
              code: "prove-foreign-abi-unbound",
              proof_mode: proofMode,
              contract_sha256: contractSha256,
              message: `parameter '${sp.name}' at index ${String(i)} has no binding for ${sigDesc}; provide explicit reg_bindings in hints`,
            }),
          ),
        );
      }
    }
    const boundReturns = new Set<string>();
    for (let i = 0; i < baseHints.retBindings.length; i++) {
      boundReturns.add((baseHints.retBindings[i] as { result: string }).result);
    }
    if (baseHints.retExprs !== undefined) {
      for (let i = 0; i < baseHints.retExprs.length; i++) {
        boundReturns.add((baseHints.retExprs[i] as { result: string }).result);
      }
    }
    for (let i = 0; i < parsedSpec.spec.returns.length; i++) {
      const sr = parsedSpec.spec.returns[i] as { name: string; abiReg?: string };
      if (boundReturns.has(sr.name) || sr.abiReg !== undefined) continue;
      if (i === 0 && defaultForeignBindings !== null && defaultForeignBindings.retReg !== null) {
        baseHints.retBindings.push({ result: sr.name, loc: defaultForeignBindings.retReg });
        boundReturns.add(sr.name);
      } else if (defaultForeignBindings !== null || isNonDefaultForeignAbi) {
        const sigDesc =
          effectiveSignatureId !== null
            ? `foreign signature '${effectiveSignatureId}' under --abi '${effectiveAbiId}'`
            : `--abi '${effectiveAbiId}'`;
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "ERROR",
              code: "prove-foreign-abi-unbound",
              proof_mode: proofMode,
              contract_sha256: contractSha256,
              message: `result '${sr.name}' at index ${String(i)} has no binding for ${sigDesc}; provide explicit ret_bindings in hints`,
            }),
          ),
        );
      }
    }
    hints = baseHints;
  }
  const nativeAbiId: string | null = !isWasmTarget ? effectiveAbiId : null;
  const resolvedNativeBindings: ProofResolvedBindings | null =
    target === "linux-aarch64"
      ? resolveArm64Bindings(parsedSpec.spec, hints)
      : target === "linux-x86_64"
        ? resolveX64Bindings(parsedSpec.spec, hints)
        : null;
  const nativeFpEnvSeal: ProofFpEnvSeal | null =
    target === "linux-x86_64" || target === "linux-aarch64"
      ? (() => {
          const effEnv = parsedSpec.spec.fpEnv ?? defaultFpEnvForTarget(target);
          const dependent =
            specUsesFp(parsedSpec.spec) ||
            nativeCalleeUsesFpInsns(routineBytes, target) ||
            anyNativeCalleeFpEnvDependent ||
            calleeLedgerSink.some((e) => e.category === "fp_env");
          return {
            dependent,
            rounding_mode: effEnv.rounding_mode,
            flush_to_zero: effEnv.flush_to_zero,
            denormals_are_zero: effEnv.denormals_are_zero,
            exceptions_masked: effEnv.exceptions_masked,
          };
        })()
      : null;
  const nativeCallerStackWindowSeal: ProofCallerStackWindowSeal | null =
    target === "linux-x86_64" || target === "linux-aarch64"
      ? proveCallerStackWindow !== null
        ? {
            forbidden_prefix_bytes: proveCallerStackWindow.forbiddenPrefixBytes,
            window_bytes: proveCallerStackWindow.windowBytes,
            writable: proveCallerStackWindow.writable,
          }
        : {
            forbidden_prefix_bytes: 0,
            window_bytes: 0,
            writable: false,
          }
      : null;

  const emitted =
    target === "wasm64-threads"
      ? emitWasm64ThreadsProofVcs(routineBytes, funcSelector as string, parsedSpec.spec, hints, proofMode === "side-channel", {
          blockingContext,
          concurrencyModel,
          fpModel,
          features: wasmFeatures,
          ownership: ownershipSpec,
          ownershipSha256,
          relyGuarantee: relyGuaranteeSpec,
          relyGuaranteeSha256,
        })
      : target === "wasm32-threads"
        ? emitWasm32ThreadsProofVcs(routineBytes, funcSelector as string, parsedSpec.spec, hints, proofMode === "side-channel", {
            blockingContext,
            concurrencyModel,
            fpModel,
            features: wasmFeatures,
            ownership: ownershipSpec,
            ownershipSha256,
            relyGuarantee: relyGuaranteeSpec,
            relyGuaranteeSha256,
          })
        : target === "wasm64"
          ? emitWasm64ProofVcs(routineBytes, funcSelector as string, parsedSpec.spec, hints, proofMode === "side-channel", {
              fpModel,
              features: wasmFeatures,
            })
          : target === "wasm32"
            ? emitWasm32ProofVcs(routineBytes, funcSelector as string, parsedSpec.spec, hints, proofMode === "side-channel", {
                fpModel,
                features: wasmFeatures,
              })
            : target === "linux-aarch64"
          ? emitArm64ProofVcs(routineBytes, parsedSpec.spec, hints, proofMode === "side-channel", smtOnlyGate, fragmentExits, proveCallerStackWindow, elfJumpTableCtx, fpModel)
          : emitX64ProofVcs(routineBytes, parsedSpec.spec, hints, proofMode === "side-channel", smtOnlyGate, fragmentExits, proveCallerStackWindow, elfJumpTableCtx, fpModel);
  if (!emitted.ok) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: emitted.code === "prove-unmodeled-insn" ? "UNMODELED" : "ERROR",
          code: emitted.code,
          proof_mode: proofMode,
          contract_sha256: contractSha256,
          message: emitted.message,
        }),
      ),
    );
  }

  if (emitDir !== null && emitDir.length > 0) {
    for (let i = 0; i < emitted.vcs.length; i++) {
      const vc = emitted.vcs[i] as (typeof emitted.vcs)[number];
      if (!writeSmtFileSafe(emitDir, vc.name, vc.smt2)) {
        return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-write-failed", message: `failed to write ${vc.name}.smt2` })));
      }
    }
    if (emitted.relaxedDivergencePlan !== undefined && emitted.relaxedDivergencePlan !== null) {
      for (let i = 0; i < emitted.relaxedDivergencePlan.queries.length; i++) {
        const dq = emitted.relaxedDivergencePlan.queries[i]!;
        if (!writeSmtFileSafe(emitDir, dq.name, dq.smt2)) {
          return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-write-failed", message: `failed to write ${dq.name}.smt2` })));
        }
      }
    }
  }

  const rodataObj = parsedContract !== null ? parsedContract.rodata : null;
  const codeVa: number | null = standaloneRodata !== null ? standaloneRodata.codeVa : null;
  const rodataVa: number | null = standaloneRodata !== null ? standaloneRodata.roVa : null;
  const rodataOffset: number | null = rodataObj !== null ? Math.ceil(routineBytes.length / Math.max(1, rodataObj.align)) * Math.max(1, rodataObj.align) : null;
  const rodataBytes: number | null = rodataObj !== null ? rodataObj.bytes : (standaloneRodata !== null ? standaloneRodata.bytes.length : null);
  const rodataSha256: string | null = rodataObj !== null ? rodataObj.sha256 : (standaloneRodata !== null ? standaloneRodata.sha256 : null);
  const elfSegmentAlign: number | null = rodataObj !== null ? Math.max(16, rodataObj.align) : null;

  const effectiveProfileId = smtOnlyGate ? "smt-only" : profile.id;

  const lowering =
    target === "wasm64-threads"
      ? "wasm64-threads-v1"
      : target === "wasm32-threads"
        ? "wasm32-threads-v1"
        : target === "wasm64"
          ? "wasm64-v1"
          : target === "wasm32"
            ? "wasm32-v1"
            : target === "linux-aarch64"
              ? (emitted.lowering ?? "arm64-v1")
              : (emitted.lowering ?? "x64-ir-v1");
  const threadsReceipt: ThreadsReceiptFields | null = isWasmThreadsTarget
    ? {
        concurrency_model: concurrencyModel,
        shared_memory: emitted.sharedMemory === true,
        atomics_count: emitted.atomicsCount ?? 0,
        proof_scope: "post-instantiation-invocation",
        blocking_context: blockingContext,
        entry_abi_granted: false,
        ptr_align: 1,
        host_memory_model_unverified: true,
        ...(emitted.ownershipPartitionSha256 !== undefined && emitted.ownershipPartitionSha256 !== null
          ? { ownership_partition_sha256: emitted.ownershipPartitionSha256 }
          : {}),
        ...(emitted.relyGuaranteeSha256 !== undefined && emitted.relyGuaranteeSha256 !== null
          ? { rely_guarantee_sha256: emitted.relyGuaranteeSha256 }
          : {}),
        ...(emitted.conditionalAssumptions !== undefined
          ? { assumptions: emitted.conditionalAssumptions }
          : {}),
      }
    : null;
  const irSchema =
    isWasmTarget
      ? null
      : target === "linux-aarch64"
        ? (emitted.irSchema ?? null)
        : (emitted.irSchema ?? IR_X64_SCHEMA);
  const hasPendingTier2 = sideChannelOk !== null && sideChannelOk.tier2EraseObligations.length > 0;

  const proofSubject = buildProofSubject({
    codeSha256: emitted.codeSha256,
    linkedImageSha256,
    sliceOffset,
    sliceLength: routineBytes.length,
    wasmFuncIndex: isWasmTarget ? (emitted.wasmFuncIndex ?? null) : null,
    fragmentExits,
  });
  const pathCoverage = routineOnlyPathCoverage();
  const elfSymbolProvenance: ElfSymbolProvenance | null =
    resolvedElfSymbol !== null
      ? buildSymbolSubjectAndProvenance(resolvedElfSymbol, {
          profileId: effectiveProfileId,
          abiId: effectiveAbiId,
          signatureId: effectiveSignatureId,
          callerStackBytes: effectiveCallerStackBytes,
          contractSha256,
          specSha256,
        }).provenance
      : null;
  const peSymbolProvenance: PeSymbolProvenance | null =
    resolvedPeSymbol !== null && resolvedParsedPe !== null
      ? {
          pe_sha256: resolvedParsedPe.pe_sha256,
          target: resolvedPeSymbol.target,
          kind: resolvedParsedPe.kind,
          symbol: resolvedPeSymbol.symbol.name,
          rva: "0x" + resolvedPeSymbol.symbol.rva.toString(16),
          vaddr: "0x" + resolvedPeSymbol.symbol.vaddr.toString(16),
          file_offset: resolvedPeSymbol.symbol.file_offset,
          size: resolvedPeSymbol.bytes.length,
          code_sha256: resolvedPeSymbol.code_sha256,
          abi: effectiveAbiId,
          signature: effectiveSignatureId,
        }
      : null;
  const machoSymbolProvenance: MachOSymbolProvenance | null =
    resolvedMachOSymbol !== null && resolvedParsedMachO !== null
      ? {
          macho_sha256: resolvedParsedMachO.macho_sha256,
          target: resolvedMachOSymbol.target,
          filetype: resolvedParsedMachO.filetype,
          symbol: resolvedMachOSymbol.symbol.name,
          vaddr: "0x" + resolvedMachOSymbol.symbol.vaddr.toString(16),
          file_offset: resolvedMachOSymbol.symbol.file_offset,
          size: resolvedMachOSymbol.bytes.length,
          code_sha256: resolvedMachOSymbol.code_sha256,
          abi: effectiveAbiId,
          signature: effectiveSignatureId,
        }
      : null;

  if (emitted.vcs.length === 0) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "UNPROVED",
          code: "prove-no-vcs-checked",
          message: "no verification conditions were emitted or checked; refusing to issue a proof receipt",
          hint: SOLVER_INSTALL_HINT,
        }),
      ),
    );
  }
  const assumedCalleesReceipt: readonly AssumedCalleeReceipt[] | null =
    assumedCalleesList.length > 0 ? assumedCalleesList : null;
  if (assumedCalleesReceipt !== null) {
    cacheEnabled = false;
  }

  if (solverChoice === "none") {
    const vcSummary = emitted.vcs.map((v) => ({
      name: v.name,
      kind: v.kind,
      status: "emitted",
      ms: 0,
      sha256: v.sha256,
      reduction_checked: false,
      reduction_status: "none" as ReductionStatus,
      solved_query_digests: [] as string[],
    }));
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          schema: PROOF_RECEIPT_SCHEMA,
          lowering,
          ir_schema: irSchema,
          ok: false,
          verdict: "UNPROVED",
          code: "prove-no-solver",
          message: "no SMT solver ran (--solver none); verification conditions were emitted but not proved",
          hint: SOLVER_INSTALL_HINT,
          target,
          proof_mode: proofMode,
          profile: effectiveProfileId,
          ...(nativeAbiId !== null ? { abi: nativeAbiId } : {}),
          ...(resolvedNativeBindings !== null ? { resolved_bindings: resolvedNativeBindings } : {}),
          ...(nativeFpEnvSeal !== null ? { fp_env: nativeFpEnvSeal } : {}),
          ...(nativeCallerStackWindowSeal !== null ? { caller_stack_window: nativeCallerStackWindowSeal } : {}),
          code_bytes: routineBytes.length,
          insn_count: emitted.insnCount,
          code_sha256: emitted.codeSha256,
          code_va: codeVa,
          rodata_va: rodataVa,
          rodata_offset: rodataOffset,
          rodata_bytes: rodataBytes,
          rodata_sha256: rodataSha256,
          elf_segment_align: elfSegmentAlign,
          contract_sha256: contractSha256,
          spec_sha256: specSha256,
          hints_sha256: hintsSha256,
          bindings_sha256: computeBindingsSha256(hints),
          vc_set_sha256: emitted.vcSetSha256,
          solved_query_set_sha256: null,
          solver: "none",
          solver_version: null,
          solver_mode: "none" as SolverMode,
          solver_binary_sha256: null,
          solver_trusted: false,
          solver_provenance: "not_applicable" as SolverProvenance,
          secondary_solver: null,
          secondary_solver_version: null,
          crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 } as CrosscheckSummary,
          counterexample: null,
          vcs: vcSummary,
          solved_queries: [] as SolvedQueryRecord[],
          side_channel: buildSideChannelReceipt(hasPendingTier2 ? "pending" : "proved"),
          subject: proofSubject,
          path_coverage: pathCoverage,
          assumption_ledger: mergeAssumptionLedgers(
            buildProofAssumptionLedger({
              target,
              sideChannelChecked: proofMode !== "functional" && hasSecrets,
              fpModel,
              callerDisjointnessAssumed,
              hasContractRequires: callerPremisesReceipt !== null,
            }),
            calleeLedgerSink,
          ),
          seal: null,
          ...(threadsReceipt !== null ? threadsReceipt : {}),
          ...(elfSymbolProvenance !== null ? { elf_symbol: elfSymbolProvenance } : {}),
          ...(peSymbolProvenance !== null ? { pe_symbol: peSymbolProvenance } : {}),
          ...(machoSymbolProvenance !== null ? { macho_symbol: machoSymbolProvenance } : {}),
          ...(assumedCalleesReceipt !== null ? { assumed_callees: assumedCalleesReceipt } : {}),
          ...(callerPremisesReceipt !== null ? { caller_premises: callerPremisesReceipt } : {}),
        }),
      ),
    );
  }

  // Pre-attest solver binaries BEFORE resolveSolverPlan spawns any subprocess (including `--version` probing).
  const preCheck = preAttestChoice(solverChoice, requireTrustedSolver);
  if (!preCheck.ok) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: preCheck.code,
          message: preCheck.message,
        }),
      ),
    );
  }

  const plan = resolveSolverPlan(solverChoice, crosscheckSolver, undefined, undefined, requireTrustedSolver);
  if (!plan.ok) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: plan.code,
          message: plan.message,
          hint: SOLVER_INSTALL_HINT,
        }),
      ),
    );
  }
  const solverAttest = attestSolverBinary(
    plan.mode === "portfolio" ? "portfolio" : plan.primary,
    null,
    plan.secondary,
    plan.primary,
  );
  if (solverAttest.error !== null) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-solver-attestation-failed",
          message: solverAttest.error,
        }),
      ),
    );
  }
  if (requireTrustedSolver && !solverAttest.trusted) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-untrusted-solver",
          message:
            "refusing to run or seal proof with unpinned PATH solver under --require-trusted-solver; pin solver binary path and sha256 in evaluator-owned ZEROLANG_SOLVER_CONFIG or ~/.zerolang/solvers.json",
        }),
      ),
    );
  }

  const jumpTableCacheBindings: ProofCacheJumpTableBinding[] = [];
  if (elfJumpTableCtx !== null && (target === "linux-x86_64" || target === "linux-aarch64")) {
    const decInsns =
      target === "linux-aarch64"
        ? (() => {
            const d = decodeArm64Leaf(routineBytes);
            return d.ok ? d.insns : null;
          })()
        : (() => {
            const d = decodeReachableX64(routineBytes);
            return d.ok ? d.insns : null;
          })();
    if (decInsns !== null) {
      const idxMap = new Map<number, number>();
      for (let i = 0; i < decInsns.length; i++) idxMap.set(decInsns[i]!.offset, i);
      const disc = discoverJumpTables(
        decInsns,
        idxMap,
        routineBytes.length,
        elfJumpTableCtx,
        target === "linux-aarch64" ? AARCH64_ARCH : X86_64_ARCH,
      );
      if (disc.ok && disc.tables.length > 0) {
        const built = buildJumpTableCacheBindings(routineBytes, decInsns, disc.tables, elfJumpTableCtx, target);
        for (let i = 0; i < built.length; i++) jumpTableCacheBindings.push(built[i]!);
      }
    }
  }

  const cacheKey = computeProofCacheKey({
    target,
    profileId: effectiveProfileId,
    proofMode,
    smtOnly: smtOnlyGate,
    ctModel: hasSecrets && proofMode !== "functional" ? ctModel : null,
    codeSha256: emitted.codeSha256,
    sliceOffset,
    sliceLength: routineBytes.length,
    linkedImageSha256,
    wasmFuncIndex: isWasmTarget ? (emitted.wasmFuncIndex ?? null) : null,
    specSha256,
    hintsSha256,
    contractSha256,
    fragmentExits,
    jumpTables: jumpTableCacheBindings,
    callees: [
      ...calleeArgs.map((arg) => ({
        targetOffset: 0,
        edgeKind: "call" as const,
        calleeKey:
          arg +
          (calleeEvidence.length > 0 ? "@" + computeQuerySetDigest(calleeEvidence) : "") +
          (calleeReceiptDigestsSink.length > 0 ? "#rcpt:" + calleeReceiptDigestsSink.join(",") : ""),
      })),
      ...calleeTailArgs.map((arg) => ({
        targetOffset: 0,
        edgeKind: "tail_jmp" as const,
        calleeKey:
          arg +
          (calleeEvidence.length > 0 ? "@" + computeQuerySetDigest(calleeEvidence) : "") +
          (calleeReceiptDigestsSink.length > 0 ? "#rcpt:" + calleeReceiptDigestsSink.join(",") : ""),
      })),
    ],
    vcSetSha256: emitted.vcSetSha256,
    lowering,
    irSchema,
    solverMode: plan.mode,
    primarySolver: plan.primary,
    primarySolverVersion: plan.primaryVersion,
    primarySolverBinarySha256: solverAttest.sha256,
    secondarySolver: plan.secondary,
    secondarySolverVersion: plan.secondaryVersion,
    secondarySolverBinarySha256: solverAttest.secondarySha256,
    crosscheckEnabled: crosscheckSolver,
    timeoutMs,
    rlimit,
    seed,
    fpModel: isWasmTarget ? fpModel : null,
    wasmFeatures: isWasmTarget && hasAnyWasmFeature(wasmFeatures) ? wasmFeatureList(wasmFeatures) : null,
    relaxedDivergenceSha256: emitted.relaxedDivergencePlan?.planSha256 ?? null,
    concurrencyModel: threadsReceipt !== null ? threadsReceipt.concurrency_model : null,
    sharedMemory: threadsReceipt !== null ? threadsReceipt.shared_memory : null,
    atomicsCount: threadsReceipt !== null ? threadsReceipt.atomics_count : null,
    proofScope: threadsReceipt !== null ? threadsReceipt.proof_scope : null,
    blockingContext: threadsReceipt !== null ? threadsReceipt.blocking_context : null,
    entryAbiGranted: threadsReceipt !== null ? threadsReceipt.entry_abi_granted : null,
    ptrAlign: threadsReceipt !== null ? threadsReceipt.ptr_align : null,
    hostMemoryModelUnverified: threadsReceipt !== null ? threadsReceipt.host_memory_model_unverified : null,
    ownershipPartitionSha256: threadsReceipt?.ownership_partition_sha256 ?? null,
    relyGuaranteeSha256: threadsReceipt?.rely_guarantee_sha256 ?? null,
    assumptions: threadsReceipt?.assumptions ?? null,
    callerPremises: callerPremisesReceipt,
  });

  if (cacheEnabled) {
    const cached = readProofCacheEntry(cacheDir, cacheKey, undefined, touchCacheMtime);
    if (
      cached !== null &&
      cached.profile === effectiveProfileId &&
      cached.proof_mode === proofMode &&
      cached.smt_only === smtOnlyGate
    ) {
      const cacheReceipt: ProofCacheReceipt = { enabled: true, hit: true, key: cacheKey };
      return donePrep(
        jsonOut(
          EXIT_OK,
          JSON.stringify({
            schema: PROOF_RECEIPT_SCHEMA,
            lowering,
            ir_schema: irSchema,
            ok: true,
            verdict: cached.verdict,
            target,
            code: cached.code,
            proof_mode: cached.proof_mode,
            profile: cached.profile,
            ...(nativeAbiId !== null ? { abi: nativeAbiId } : {}),
            ...(resolvedNativeBindings !== null ? { resolved_bindings: resolvedNativeBindings } : {}),
            ...(nativeFpEnvSeal !== null ? { fp_env: nativeFpEnvSeal } : {}),
            ...(nativeCallerStackWindowSeal !== null ? { caller_stack_window: nativeCallerStackWindowSeal } : {}),
            code_bytes: routineBytes.length,
            insn_count: emitted.insnCount,
            code_sha256: emitted.codeSha256,
            code_va: codeVa,
            rodata_va: rodataVa,
            rodata_offset: rodataOffset,
            rodata_bytes: rodataBytes,
            rodata_sha256: rodataSha256,
            elf_segment_align: elfSegmentAlign,
            contract_sha256: contractSha256,
            spec_sha256: specSha256,
            hints_sha256: hintsSha256,
            bindings_sha256: computeBindingsSha256(hints),
            vc_set_sha256: emitted.vcSetSha256,
            solved_query_set_sha256: cached.solved_query_set_sha256,
            solver: cached.solver,
            solver_version: cached.solver_version,
            solver_mode: cached.solver_mode,
            solver_binary_sha256: solverAttest.sha256,
            solver_trusted: solverAttest.trusted,
            solver_provenance: solverAttest.provenance,
            secondary_solver: cached.secondary_solver,
            secondary_solver_version: cached.secondary_solver_version,
            crosscheck: cached.crosscheck,
            rlimit,
            cache: cacheReceipt,
            counterexample: null,
            vcs: cached.vcs,
            solved_queries: cached.solved_queries,
            side_channel: buildSideChannelReceipt("proved"),
            subject: proofSubject,
            path_coverage: pathCoverage,
            assumption_ledger: mergeAssumptionLedgers(
              buildProofAssumptionLedger({
                target,
                sideChannelChecked: proofMode !== "functional" && hasSecrets,
                fpModel,
                callerDisjointnessAssumed,
                hasContractRequires: callerPremisesReceipt !== null,
              }),
              calleeLedgerSink,
            ),
            // Cache hits never mint a fresh evaluator seal; gate-grade proof credit requires
            // a live uncached replay (--no-cache --rlimit) or an already-sealed receipt.
            seal: null,
            ...(threadsReceipt !== null ? threadsReceipt : {}),
            ...(elfSymbolProvenance !== null ? { elf_symbol: elfSymbolProvenance } : {}),
            ...(peSymbolProvenance !== null ? { pe_symbol: peSymbolProvenance } : {}),
            ...(machoSymbolProvenance !== null ? { macho_symbol: machoSymbolProvenance } : {}),
            ...(assumedCalleesReceipt !== null ? { assumed_callees: assumedCalleesReceipt } : {}),
            ...(callerPremisesReceipt !== null ? { caller_premises: callerPremisesReceipt } : {}),
            ...(emitted.relaxedDivergencePlan !== undefined && emitted.relaxedDivergencePlan !== null
              ? {
                  relaxed_divergence: {
                    checked: true,
                    status: "independent",
                    sites: emitted.relaxedDivergencePlan.sites.slice(),
                    queries_checked: emitted.relaxedDivergencePlan.queries.length,
                    witness: null,
                  } as RelaxedDivergenceReport,
                }
              : {}),
          }),
        ),
      );
    }
  }

  return {
    kind: "solve",
    target,
    lowering,
    irSchema,
    threadsReceipt,
    assumptionLedger: mergeAssumptionLedgers(
      buildProofAssumptionLedger({
        target,
        sideChannelChecked: proofMode !== "functional" && hasSecrets,
        fpModel,
        callerDisjointnessAssumed,
        hasContractRequires: callerPremisesReceipt !== null,
      }),
      calleeLedgerSink,
    ),
    havocReplayBytes: threadsReceipt !== null && threadsReceipt.concurrency_model === "interference-havoc" ? routineBytes : null,
    havocReplayFuncIndex:
      threadsReceipt !== null && threadsReceipt.concurrency_model === "interference-havoc"
        ? (emitted.wasmFuncIndex ?? null)
        : null,
    proofMode,
    smtOnlyGate,
    hasSecrets,
    hasPendingTier2,
    callerDisjointnessAssumed,
    profileId: effectiveProfileId,
    nativeAbiId,
    resolvedBindings: resolvedNativeBindings,
    nativeFpEnv: nativeFpEnvSeal,
    nativeCallerStackWindow: nativeCallerStackWindowSeal,
    codeBytes: routineBytes.length,
    insnCount: emitted.insnCount,
    codeSha256: emitted.codeSha256,
    codeVa,
    rodataVa,
    rodataOffset,
    rodataBytes,
    rodataSha256,
    elfSegmentAlign,
    contractSha256,
    specSha256,
    hintsSha256,
    bindingsSha256: computeBindingsSha256(hints),
    vcSetSha256: emitted.vcSetSha256,
    vcs: emitted.vcs,
    calleeEvidence,
    plan,
    crosscheckSolver,
    timeoutMs,
    rlimit,
    seed,
    cacheEnabled,
    cacheDir,
    cacheMaxBytes,
    cacheKey,
    jobs,
    usePersistentZ3,
    subject: proofSubject,
    pathCoverage,
    pathCoveragePlan: emitted.pathCoveragePlan ?? null,
    relaxedDivergencePlan: emitted.relaxedDivergencePlan ?? null,
    solverBinarySha256: solverAttest.sha256,
    solverTrusted: solverAttest.trusted,
    solverProvenance: solverAttest.provenance,
    buildSideChannelReceipt,
    elfSymbol: elfSymbolProvenance,
    peSymbol: peSymbolProvenance,
    machoSymbol: machoSymbolProvenance,
    assumedCallees: assumedCalleesReceipt,
    callerPremises: callerPremisesReceipt,
  };
}

function computeFinalVerdict(
  prep: Extract<PreparedProve, { kind: "solve" }>,
  batch: BatchVcOutcome,
): string {
  if (!batch.ok) return batch.verdict;
  if (prep.threadsReceipt !== null && isConditionalConcurrencyModel(prep.threadsReceipt.concurrency_model)) {
    return "CONDITIONAL_PROVED";
  }
  if (prep.assumedCallees !== null && prep.assumedCallees.length > 0) {
    return "CONDITIONAL_PROVED";
  }
  if (prep.callerDisjointnessAssumed) {
    return "CONDITIONAL_PROVED";
  }
  if (prep.callerPremises !== null && prep.callerPremises.length > 0) {
    return "CONDITIONAL_PROVED";
  }
  return prep.proofMode === "side-channel"
    ? "SIDE_CHANNEL_PROVED"
    : prep.proofMode === "functional" && prep.hasSecrets
      ? "FUNCTIONAL_PROVED"
      : "PROVED";
}

function formatProveBatch(
  prep: Extract<PreparedProve, { kind: "solve" }>,
  batch: BatchVcOutcome,
  solvedQueries: readonly SolvedQueryRecord[],
  resolvedPathCoverage: ProofPathCoverage,
  skipSeal = false,
  relaxedDivergence: EvaluateRelaxedDivergenceResult | null = null,
): ExperimentalResult {
  const vcReports: CachedVcReport[] = [];
  for (let i = 0; i < batch.vcResults.length; i++) {
    const entry = batch.vcResults[i] as (typeof batch.vcResults)[number];
    const r = entry.result;
    vcReports.push({
      name: entry.name,
      kind: entry.kind,
      status: r.status,
      ms: r.ms,
      steps: r.steps !== undefined && r.steps !== null ? r.steps : undefined,
      sha256: entry.sha256,
      reduction_checked: r.reductionChecked,
      reduction_status: r.reductionStatus,
      solved_query_digests: r.solvedQueryDigests,
      detail: r.status === "unsat" || r.status === "sat" ? undefined : r.detail,
    });
  }

  let batchOk = batch.ok;
  let verdict = computeFinalVerdict(prep, batch);
  let resultCode = batch.code;
  let resultMessage: string | null = null;
  let resultHint: string | null = null;
  if (batchOk && (vcReports.length === 0 || solvedQueries.length === 0)) {
    batchOk = false;
    verdict = "UNPROVED";
    resultCode = "prove-no-vcs-checked";
    resultMessage = "no verification conditions were checked by a solver; refusing to issue a proof receipt";
    resultHint = SOLVER_INSTALL_HINT;
  }
  if (batchOk && relaxedDivergence !== null) {
    if (relaxedDivergence.report.status === "divergent") {
      batchOk = false;
      verdict = "REFUTED";
      resultCode = "prove-relaxed-divergence";
      resultMessage = formatRelaxedDivergenceMessage(relaxedDivergence.report);
    } else if (relaxedDivergence.report.status === "unknown") {
      batchOk = false;
      verdict = "UNKNOWN";
      resultCode = relaxedDivergence.disagreement ? "prove-solver-disagreement" : "prove-relaxed-divergence-unknown";
      resultMessage = formatRelaxedDivergenceMessage(relaxedDivergence.report);
    }
  }
  let emittedCounterexample = verdict === "REFUTED" ? (batch.counterexample ?? null) : null;
  if (
    !batchOk &&
    verdict === "REFUTED" &&
    prep.threadsReceipt !== null &&
    prep.threadsReceipt.concurrency_model === "interference-havoc"
  ) {
    const confirmedTrap = replayHavocCounterexampleTrap(
      prep.havocReplayBytes,
      prep.havocReplayFuncIndex,
      batch.counterexample ?? null,
    );
    if (!confirmedTrap) {
      verdict = "UNKNOWN";
      resultCode = "prove-havoc-inconclusive";
      emittedCounterexample = null;
    }
  }
  const erasureStatus: SecretErasureStatus =
    batchOk
      ? "proved"
      : verdict === "REFUTED"
        ? "failed"
        : prep.hasPendingTier2
          ? "pending"
          : "proved";
  const solvedQuerySetSha256 = solvedQueries.length > 0 ? computeQuerySetDigest(solvedQueries) : null;
  const solverLabel = prep.plan.mode === "portfolio" ? "portfolio" : prep.plan.primary;
  if (prep.cacheEnabled && batchOk && solvedQuerySetSha256 !== null) {
    const cacheRecord: CachedProofRecord = {
      schema: PROVE_CACHE_SCHEMA,
      key: prep.cacheKey,
      ok: true,
      verdict,
      code: batch.code,
      profile: prep.profileId,
      proof_mode: prep.proofMode,
      smt_only: prep.smtOnlyGate,
      solver: solverLabel,
      solver_version: prep.plan.primaryVersion,
      solver_mode: prep.plan.mode,
      secondary_solver: prep.plan.secondary,
      secondary_solver_version: prep.plan.secondaryVersion,
      crosscheck: batch.crosscheck,
      solved_query_set_sha256: solvedQuerySetSha256,
      vcs: vcReports,
      solved_queries: [...solvedQueries],
    };
    writeProofCacheEntry(prep.cacheDir, prep.cacheKey, cacheRecord, prep.cacheMaxBytes);
  }
  const cacheReceipt: ProofCacheReceipt = {
    enabled: prep.cacheEnabled,
    hit: false,
    key: prep.cacheEnabled ? prep.cacheKey : null,
  };
  const sideChannelReceipt = prep.buildSideChannelReceipt(erasureStatus);
  // --smt-only bypasses the static verifier gate and must never mint an evaluator HMAC seal.
  const freshSeal = !skipSeal && !prep.smtOnlyGate && prep.profileId !== "smt-only" && batchOk
    ? trySealProofReceipt(buildProofSealPayload({
        schema: PROOF_RECEIPT_SCHEMA,
        lowering: prep.lowering,
        ir_schema: prep.irSchema,
        ok: batchOk,
        verdict,
        target: prep.target,
        proof_mode: prep.proofMode,
        profile: prep.profileId,
        abi: prep.nativeAbiId,
        resolved_bindings: prep.resolvedBindings,
        fp_env: prep.nativeFpEnv,
        caller_stack_window: prep.nativeCallerStackWindow,
        code_sha256: prep.codeSha256,
        code_va: prep.codeVa,
        rodata_va: prep.rodataVa,
        rodata_bytes: prep.rodataBytes,
        rodata_pie: prep.rodataVa !== null ? false : null,
        rodata_sha256: prep.rodataSha256,
        contract_sha256: prep.contractSha256,
        spec_sha256: prep.specSha256,
        hints_sha256: prep.hintsSha256,
        bindings_sha256: prep.bindingsSha256,
        vc_set_sha256: prep.vcSetSha256,
        solved_query_set_sha256: solvedQuerySetSha256,
        solver: solverLabel,
        solver_version: prep.plan.primaryVersion,
        solver_mode: prep.plan.mode,
        solver_binary_sha256: prep.solverBinarySha256,
        solver_trusted: prep.solverTrusted,
        solver_provenance: prep.solverProvenance,
        secondary_solver: prep.plan.secondary,
        secondary_solver_version: prep.plan.secondaryVersion,
        crosscheck: batch.crosscheck,
        rlimit: prep.rlimit,
        side_channel: sideChannelReceipt,
        subject: prep.subject,
        path_coverage: resolvedPathCoverage,
        threads: prep.threadsReceipt !== null ? { ...prep.threadsReceipt } : null,
        assumed_callees: prep.assumedCallees,
        caller_premises: prep.callerPremises,
        assumption_ledger: prep.assumptionLedger,
      }))
    : null;
  return jsonOut(
    batchOk ? EXIT_OK : EXIT_REFUSED,
    JSON.stringify({
      schema: PROOF_RECEIPT_SCHEMA,
      lowering: prep.lowering,
      ir_schema: prep.irSchema,
      ok: batchOk,
      verdict,
      target: prep.target,
      code: resultCode,
      ...(resultMessage !== null ? { message: resultMessage } : {}),
      ...(resultHint !== null ? { hint: resultHint } : {}),
      proof_mode: prep.proofMode,
      profile: prep.profileId,
      ...(prep.nativeAbiId !== null ? { abi: prep.nativeAbiId } : {}),
      ...(prep.resolvedBindings !== null ? { resolved_bindings: prep.resolvedBindings } : {}),
      ...(prep.nativeFpEnv !== null ? { fp_env: prep.nativeFpEnv } : {}),
      ...(prep.nativeCallerStackWindow !== null ? { caller_stack_window: prep.nativeCallerStackWindow } : {}),
      code_bytes: prep.codeBytes,
      insn_count: prep.insnCount,
      code_sha256: prep.codeSha256,
      code_va: prep.codeVa,
      rodata_va: prep.rodataVa,
      rodata_offset: prep.rodataOffset,
      rodata_bytes: prep.rodataBytes,
      ...(prep.rodataVa !== null ? { rodata_pie: false } : {}),
      rodata_sha256: prep.rodataSha256,
      elf_segment_align: prep.elfSegmentAlign,
      contract_sha256: prep.contractSha256,
      spec_sha256: prep.specSha256,
      hints_sha256: prep.hintsSha256,
      bindings_sha256: prep.bindingsSha256,
      vc_set_sha256: prep.vcSetSha256,
      solved_query_set_sha256: solvedQuerySetSha256,
      solver: solverLabel,
      solver_version: prep.plan.primaryVersion,
      solver_mode: prep.plan.mode,
      solver_binary_sha256: prep.solverBinarySha256,
      solver_trusted: prep.solverTrusted,
      solver_provenance: prep.solverProvenance,
      secondary_solver: prep.plan.secondary,
      secondary_solver_version: prep.plan.secondaryVersion,
      crosscheck: batch.crosscheck,
      rlimit: prep.rlimit,
      cache: cacheReceipt,
      counterexample: emittedCounterexample,
      vcs: vcReports,
      solved_queries: solvedQueries,
      side_channel: sideChannelReceipt,
      subject: prep.subject,
      path_coverage: resolvedPathCoverage,
      assumption_ledger: prep.assumptionLedger,
      seal: freshSeal,
      ...(prep.threadsReceipt !== null ? prep.threadsReceipt : {}),
      ...(prep.elfSymbol !== null ? { elf_symbol: prep.elfSymbol } : {}),
      ...(prep.peSymbol !== null ? { pe_symbol: prep.peSymbol } : {}),
      ...(prep.machoSymbol !== null ? { macho_symbol: prep.machoSymbol } : {}),
      ...(prep.assumedCallees !== null ? { assumed_callees: prep.assumedCallees } : {}),
      ...(prep.callerPremises !== null ? { caller_premises: prep.callerPremises } : {}),
      ...(relaxedDivergence !== null ? { relaxed_divergence: relaxedDivergence.report } : {}),
    }),
  );
}

export type ProveCacheProbeResult =
  | { kind: "hit"; json: string; codeSha256: string }
  | { kind: "miss"; codeSha256: string; vcSetSha256: string; profile: string }
  | { kind: "error"; status: number; json: string };

/**
 * Strictly read-only proof cache probe using the exact `prepareProve` key computation without
 * touching cache mtimes, writing any file, or launching any solver.
 */
export function checkProveCacheReadOnly(
  args: readonly string[],
  hexTextOverride?: string,
): ProveCacheProbeResult {
  const prep = prepareProve(args, hexTextOverride, false);
  if (prep.kind === "done") {
    const body = prep.result.json ?? "";
    if (prep.result.status === EXIT_OK && body.includes('"hit":true')) {
      const m = body.match(/"code_sha256":"([^"]+)"/);
      return { kind: "hit", json: body, codeSha256: m !== null ? (m[1] as string) : "" };
    }
    return { kind: "error", status: prep.result.status, json: body };
  }
  return {
    kind: "miss",
    codeSha256: prep.codeSha256,
    vcSetSha256: prep.vcSetSha256,
    profile: prep.smtOnlyGate ? "smt-only" : prep.profileId,
  };
}

/**
 * Strictly read-only synchronous prove helper (`--no-cache`, zero files written) for LSP
 * `didSave` re-proving and `zero.proveRange`.
 */
export function runProveReadOnly(
  args: readonly string[],
  hexTextOverride?: string,
): ExperimentalResult {
  const fullArgs: string[] = [];
  for (let i = 0; i < args.length; i++) fullArgs.push(args[i] as string);
  if (fullArgs.indexOf("--no-cache") < 0) fullArgs.push("--no-cache");
  const prep = prepareProve(fullArgs, hexTextOverride, false);
  if (prep.kind === "done") return prep.result;
  const solvedQueries: SolvedQueryRecord[] = [...prep.calleeEvidence];
  const batch = solveVcBatchWithEvidence({
    solver: prep.plan.primary,
    vcs: prep.vcs,
    timeoutMs: prep.timeoutMs,
    rlimit: prep.rlimit,
    seed: prep.seed,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: solvedQueries,
  });
  const relaxedDivergence =
    prep.relaxedDivergencePlan !== null && batch.ok
      ? evaluateRelaxedDivergenceSync({
          plan: prep.relaxedDivergencePlan,
          solver: prep.plan.primary,
          solverMode: prep.plan.mode,
          secondarySolver: prep.plan.secondary,
          crosscheckSolver: prep.crosscheckSolver,
          timeoutMs: prep.timeoutMs,
          rlimit: prep.rlimit,
        })
      : null;
  return formatProveBatch(prep, batch, solvedQueries, prep.pathCoverage, true, relaxedDivergence);
}

const SMT_ONLY_DEPRECATION_WARNING =
  "warning: --smt-only is deprecated and produces unsealed receipts. Use a static verifier profile instead.\n";

function attachSmtOnlyDeprecation(args: readonly string[], res: ExperimentalResult): ExperimentalResult {
  let hasSmtOnly = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--smt-only") {
      hasSmtOnly = true;
      break;
    }
  }
  if (!hasSmtOnly) return res;
  if (res.error.indexOf(SMT_ONLY_DEPRECATION_WARNING) >= 0) return res;
  return {
    status: res.status,
    report: res.report,
    json: res.json,
    text: res.text,
    error: SMT_ONLY_DEPRECATION_WARNING + res.error,
  };
}

function stripEquivTrapPadding(arch: ArchDescriptor, bytes: readonly number[]): number[] {
  let end = bytes.length;
  if (arch.id === "linux-aarch64") {
    while (
      end >= 4 &&
      bytes[end - 4] === 0x00 &&
      bytes[end - 3] === 0x00 &&
      bytes[end - 2] === 0x20 &&
      bytes[end - 1] === 0xd4
    ) {
      end -= 4;
    }
  } else {
    while (end > 0 && bytes[end - 1] === 0xcc) {
      end -= 1;
    }
  }
  const out: number[] = [];
  for (let i = 0; i < end; i++) out.push(bytes[i] as number);
  return out;
}

function equivErr(code: string, message: string): ExperimentalResult {
  return jsonOut(1, JSON.stringify({ ok: false, code, message }, null, 2));
}

function runProveEquivOrig(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const elfArg = flagValue(flags, "elf");
  const manifestArg = flagValue(flags, "manifest");
  const outArg = flagValue(flags, "out");
  const solverArg = flagValue(flags, "solver");
  const timeoutArg = flagValue(flags, "timeout-ms");
  const rlimitArg = flagValue(flags, "rlimit");
  const requireTrustedSolver = flags.some((f) => f.name === "require-trusted-solver");
  const crosscheckSolver = flags.some((f) => f.name === "crosscheck-solver");

  if (elfArg === null || elfArg.length === 0) {
    return usageError("--equiv-orig requires --elf <path>");
  }
  if (manifestArg === null || manifestArg.length === 0) {
    return usageError("--equiv-orig requires --manifest <path>");
  }

  let solverChoice: SolverChoice = "auto";
  if (solverArg !== null) {
    if (solverArg !== "auto" && solverArg !== "z3" && solverArg !== "bitwuzla" && solverArg !== "cvc5") {
      return usageError(`--solver must be auto, z3, bitwuzla, or cvc5 (got "${solverArg}")`);
    }
    solverChoice = solverArg;
  }

  // Enforce `--require-trusted-solver` BEFORE spawning any solver subprocess (including --version).
  if (requireTrustedSolver) {
    if (crosscheckSolver) {
      const z3Pre = attestSolverBinary("z3", null, null);
      const bwPre = attestSolverBinary("bitwuzla", null, null);
      const cvc5Pre = attestSolverBinary("cvc5", null, null);
      const preErr = z3Pre.error ?? bwPre.error ?? cvc5Pre.error;
      if (preErr !== null) {
        return equivErr("prove-solver-attestation-failed", preErr);
      }
      const trustedCount = (z3Pre.trusted ? 1 : 0) + (bwPre.trusted ? 1 : 0) + (cvc5Pre.trusted ? 1 : 0);
      const primaryOk =
        solverChoice === "auto"
          ? trustedCount >= 2
          : solverChoice === "z3"
            ? z3Pre.trusted && (bwPre.trusted || cvc5Pre.trusted)
            : solverChoice === "bitwuzla"
              ? bwPre.trusted && (z3Pre.trusted || cvc5Pre.trusted)
              : cvc5Pre.trusted && (z3Pre.trusted || bwPre.trusted);
      if (!primaryOk) {
        return equivErr(
          "prove-untrusted-solver",
          "refusing to run or seal crosscheck equivalence proof without two pinned solvers under --require-trusted-solver; pin solver binary paths and sha256 in ZEROLANG_SOLVER_CONFIG or ~/.zerolang/solvers.json",
        );
      }
    } else if (solverChoice === "z3" || solverChoice === "bitwuzla" || solverChoice === "cvc5") {
      const preAttest = attestSolverBinary(solverChoice, null, null);
      if (preAttest.error !== null) {
        return equivErr("prove-solver-attestation-failed", preAttest.error);
      }
      if (!preAttest.trusted) {
        return equivErr(
          "prove-untrusted-solver",
          "refusing to run or seal equivalence proof with unpinned PATH solver under --require-trusted-solver; pin solver binary path and sha256 in ZEROLANG_SOLVER_CONFIG or ~/.zerolang/solvers.json",
        );
      }
    } else {
      const z3Pre = attestSolverBinary("z3", null, null);
      const bwPre = attestSolverBinary("bitwuzla", null, null);
      const cvc5Pre = attestSolverBinary("cvc5", null, null);
      const preErr = z3Pre.error ?? bwPre.error ?? cvc5Pre.error;
      if (preErr !== null) {
        return equivErr("prove-solver-attestation-failed", preErr);
      }
      if (z3Pre.trusted) {
        solverChoice = "z3";
      } else if (bwPre.trusted) {
        solverChoice = "bitwuzla";
      } else if (cvc5Pre.trusted) {
        solverChoice = "cvc5";
      } else {
        return equivErr(
          "prove-untrusted-solver",
          "refusing to run or seal equivalence proof with unpinned PATH solver under --require-trusted-solver; pin solver binary path and sha256 in ZEROLANG_SOLVER_CONFIG or ~/.zerolang/solvers.json",
        );
      }
    }
  }

  let timeoutMs = 15_000;
  if (timeoutArg !== null) {
    const parsed = Number(timeoutArg);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      return usageError(`invalid --timeout-ms value: ${timeoutArg}`);
    }
    timeoutMs = parsed;
  }

  let rlimit: number | null = null;
  if (rlimitArg !== null) {
    const parsed = Number(rlimitArg);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      return usageError(`invalid --rlimit value: ${rlimitArg}`);
    }
    rlimit = parsed;
  }

  const elfRead = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (elfRead.ok === false) {
    if (elfRead.kind === "too-large") {
      return equivErr("elf-too-large", `${elfArg} exceeds ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`);
    }
    return usageError(elfRead.detail);
  }

  const manRead = readManifestFileBounded(manifestArg, MAX_NATIVE_PATCH_MANIFEST_BYTES);
  if (manRead.ok === false) {
    if (manRead.kind === "too-large") {
      return equivErr("manifest-too-large", manRead.detail);
    }
    return usageError(manRead.detail);
  }

  const parsedMan = parseNativePatchManifestJson(manRead.text);
  if (parsedMan.ok === false) {
    return equivErr(parsedMan.code, parsedMan.message);
  }
  const manifest = parsedMan.manifest;

  const actualInputSha = hashBinaryBytes(elfRead.bytes);
  if (actualInputSha !== manifest.input_binary_sha256) {
    return equivErr(
      "input-digest-mismatch",
      `input binary digest ${actualInputSha} does not match manifest ${manifest.input_binary_sha256}`,
    );
  }

  const parsedElfRes = parseForeignElf(elfRead.bytes);
  if (parsedElfRes.ok === false) {
    return equivErr(parsedElfRes.code, parsedElfRes.message);
  }
  const parsedElf = parsedElfRes.elf;
  if (parsedElf.target !== manifest.target) {
    return equivErr("target-mismatch", `ELF target "${parsedElf.target}" does not match manifest target "${manifest.target}"`);
  }
  const arch = archById(parsedElf.target);
  if (arch === null) {
    return equivErr("unsupported-target", `unsupported target "${parsedElf.target}"`);
  }
  if (!isForeignAbiId(manifest.abi)) {
    return equivErr("unsupported-foreign-abi", `unknown manifest ABI "${manifest.abi}"`);
  }
  const abiSpec = foreignAbiSpecFor(manifest.abi, parsedElf.target);
  if (abiSpec === null) {
    return equivErr("unsupported-foreign-abi", `ABI "${manifest.abi}" is not valid for target "${parsedElf.target}"`);
  }
  if (abiSpec.stackOnlyArgs || abiSpec.argRegs.length === 0) {
    return equivErr(
      "prove-equiv-unsupported-abi",
      `ABI "${abiSpec.id}" passes arguments on the stack and is not supported by --equiv-orig`,
    );
  }
  const spRegName = parsedElf.target === "linux-aarch64" ? "sp" : "rsp";
  const equivPreservedRegs: string[] = [spRegName];
  for (let i = 0; i < abiSpec.preservedRegs.length; i++) {
    const r = abiSpec.preservedRegs[i] as string;
    if (equivPreservedRegs.indexOf(r) < 0) equivPreservedRegs.push(r);
  }
  const equivWatchRegs: string[] = abiSpec.argRegs.slice(0, 6);
  const ptrReg = abiSpec.argRegs.length >= 1 ? (abiSpec.argRegs[0] as string) : undefined;
  const lenReg = abiSpec.argRegs.length >= 2 ? (abiSpec.argRegs[1] as string) : undefined;
  const targetVa = parseHexVa(manifest.target_vaddr);
  if (targetVa === null) {
    return equivErr("manifest-invalid", "invalid manifest target_vaddr");
  }
  const resolvedRes = resolveElfSymbol(elfRead.bytes, parsedElf, manifest.target_symbol, targetVa);
  if (resolvedRes.ok === false) {
    return equivErr(resolvedRes.code, resolvedRes.message);
  }
  const resolved = resolvedRes.resolved;

  const acValidated = validateArgContract(
    manifest.arg_contract.kind,
    manifest.arg_contract.kind === "opaque-ints" ? null : manifest.arg_contract.justification,
  );
  if (acValidated.ok === false) {
    return equivErr(acValidated.code, acValidated.message);
  }
  const argContract = acValidated.contract;
  if (argContract.kind !== "opaque-ints" && !isGuestExecForeignSignature(argContract.kind)) {
    return equivErr(
      "prove-equiv-unsupported-contract",
      `arg_contract "${argContract.kind}" is a multi-buffer/writable preset not yet supported by --equiv-orig`,
    );
  }
  const equivArgContractKind: "opaque-ints" | "buf-len-to-u64" | "bytes-slice-to-u64" | "string-to-u64" =
    argContract.kind === "opaque-ints" ? "opaque-ints" : argContract.kind;

  const profileRaw: LeafProfile | null =
    arch.id === "linux-aarch64" ? arm64ProfileById(manifest.profile) : profileById(manifest.profile);
  const profile: LeafProfile = profileRaw !== null ? profileRaw : defaultProfileForArch(arch);
  if (profile.id !== manifest.profile) {
    return equivErr("unknown-profile", `unknown profile "${manifest.profile}" for ${arch.id}`);
  }

  let codeSplice: NativePatchSplice | null = null;
  for (let i = 0; i < manifest.splices.length; i++) {
    const sp = manifest.splices[i] as NativePatchSplice;
    if (sp.kind === "code") {
      codeSplice = sp;
      break;
    }
  }
  if (codeSplice === null) {
    return equivErr("manifest-invalid", 'manifest does not contain a "code" splice');
  }
  if (
    codeSplice.file_offset !== resolved.fileOffset ||
    codeSplice.length !== resolved.size ||
    codeSplice.vaddr !== formatHexVa(resolved.vaddr)
  ) {
    return equivErr("code-splice-target-mismatch", `code splice does not match resolved symbol "${resolved.symbol}"`);
  }
  if (codeSplice.expected_hex !== bytesToHexLower(resolved.codeBytes)) {
    return equivErr("expected-bytes-mismatch", `code splice expected_hex does not match input binary bytes for "${resolved.symbol}"`);
  }
  const outDigestCheck = computeExpectedOutputDigest(elfRead.bytes, manifest.splices);
  if (outDigestCheck.ok === false || outDigestCheck.sha256 !== manifest.expected_output_sha256) {
    return equivErr("rederivation-mismatch", "manifest expected_output_sha256 does not match simulated splice output");
  }

  const newPadded = hexToBytesStrict(codeSplice.new_hex);
  if (newPadded === null) {
    return equivErr("manifest-invalid", "bad hex in manifest code splice");
  }
  const newBytes = stripEquivTrapPadding(arch, newPadded);
  const leafCheck = verifyFramelessLeafReplacement(arch, newBytes, resolved.size, profile, manifest.abi, argContract);
  if (leafCheck.ok === false) {
    return equivErr(leafCheck.code, leafCheck.message);
  }

  // Also statically verify the original symbol's memory bounds & write contract under the same
  // ABI and argument contract (allowing a standard stack frame for the original's prologue/epilogue),
  // failing closed if the original performs unchecked/faulting loads or unauthorized writes.
  const origProfile: LeafProfile = {
    ...profile,
    maxLeafBytes: Math.max(profile.maxLeafBytes, resolved.size),
    maxFrameBytes: Math.max(profile.maxFrameBytes, 1024),
    maxLocalBytes: Math.max(profile.maxLocalBytes, 1024),
    maxStackBytes: Math.max(profile.maxStackBytes, 1024),
  };
  const origAbiCtxRes = resolveForeignAbiContext({
    abi: manifest.abi,
    target: arch.id,
    signature: argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind,
    callerStackBytes: 0,
    profile: origProfile,
    hasExplicitContract: false,
  });
  if (origAbiCtxRes.ok === false) {
    return equivErr(origAbiCtxRes.code, origAbiCtxRes.message);
  }
  const origVerify = verifyLeaf(
    resolved.codeBytes,
    origProfile,
    null,
    null,
    null,
    "bytes",
    null,
    null,
    origAbiCtxRes.verifyCtx,
  );
  if (origVerify.ok === false) {
    return equivErr(
      "prove-orig-unsafe-memory",
      `original symbol "${resolved.symbol}" failed leaf memory/safety verification (${origVerify.code}): ${origVerify.message}`,
    );
  }

  const codeSpliceSha =
    "sha256:" +
    createHash("sha256")
      .update(
        "zerolang-native-patch-code-splice-v1\n" +
          String(codeSplice.file_offset) + "\n" +
          codeSplice.vaddr + "\n" +
          codeSplice.expected_hex + "\n" +
          codeSplice.new_hex,
        "utf8",
      )
      .digest("hex");

  let symbolBinding: "local" | "global" | "weak" | "other" = "other";
  for (let i = 0; i < parsedElf.symbols.length; i++) {
    const s = parsedElf.symbols[i] as ElfSymbolEntry;
    if (s.vaddr === resolved.vaddr && s.name === resolved.symbol) {
      symbolBinding = s.binding;
      break;
    }
  }

  let normalizedClobberAssumption = null;
  if (manifest.clobber_assumption !== undefined) {
    const caRes = validateClobberAssumption(manifest.clobber_assumption, manifest.target, symbolBinding);
    if (caRes.ok === false) {
      return equivErr(caRes.code, caRes.message);
    }
    normalizedClobberAssumption = caRes.normalized;
  }

  let normalizedStructBounds = null;
  if (manifest.struct_bounds !== undefined) {
    const sbRes = validateStructBounds(manifest.struct_bounds, manifest.target, manifest.abi, argContract);
    if (sbRes.ok === false) {
      return equivErr(sbRes.code, sbRes.message);
    }
    normalizedStructBounds = sbRes.normalized;
    return equivErr(
      "prove-equiv-unsupported-struct-bounds",
      "prove --equiv-orig does not yet model struct_bounds pointer preconditions in SMT",
    );
  }

  const combinedContractSha =
    normalizedClobberAssumption === null && normalizedStructBounds === null
      ? computeArgContractSha256(argContract)
      : sha256TextHex(
          computeArgContractSha256(argContract) +
            "\n" +
            computeExtraContractsSha256(normalizedClobberAssumption, normalizedStructBounds),
        );

  const provenance = buildSymbolSubjectAndProvenance(resolved, {
    profileId: profile.id,
    abiId: manifest.abi,
    signatureId: argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind,
    callerStackBytes: 0,
    contractSha256: combinedContractSha,
    verifiedCallees: [],
  });

  const report = proveEquivOrig({
    target: parsedElf.target,
    abi: manifest.abi,
    targetSymbol: resolved.symbol,
    targetVaddr: formatHexVa(resolved.vaddr),
    inputBinarySha256: manifest.input_binary_sha256,
    expectedOutputSha256: manifest.expected_output_sha256,
    codeSpliceSha256: codeSpliceSha,
    verificationSubjectDigest: provenance.subject.verification_subject_digest,
    origBytes: resolved.codeBytes,
    newBytes,
    argContractKind: equivArgContractKind,
    ptrReg,
    lenReg,
    preservedRegs: equivPreservedRegs,
    watchInputRegs: equivWatchRegs,
    requireXmm15Zero: abiSpec.requireXmm15ZeroAtRet,
    solverChoice,
    crosscheckSolver,
    requireTrustedSolver,
    timeoutMs,
    rlimit,
  });

  if (outArg !== null && outArg.length > 0 && report.ok && report.verdict === "proved") {
    const evBytes = Buffer.from(JSON.stringify(report.evidence, null, 2) + "\n", "utf8");
    const wr = writeBytesAtomic(outArg, evBytes, 0o644);
    if (wr.ok === false) {
      return usageError(wr.detail);
    }
  }

  return jsonOut(report.ok ? 0 : 1, JSON.stringify(report, null, 2));
}

function runProve(args: readonly string[]): ExperimentalResult {
  if (args.indexOf("--equiv-orig") >= 0) {
    return runProveEquivOrig(args);
  }
  const prep = prepareProve(args);
  if (prep.kind === "done") return attachSmtOnlyDeprecation(args, prep.result);
  const solvedQueries: SolvedQueryRecord[] = [...prep.calleeEvidence];
  const batch = solveVcBatchWithEvidence({
    solver: prep.plan.primary,
    vcs: prep.vcs,
    timeoutMs: prep.timeoutMs,
    rlimit: prep.rlimit,
    seed: prep.seed,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: solvedQueries,
  });
  const relaxedDivergence =
    prep.relaxedDivergencePlan !== null && batch.ok
      ? evaluateRelaxedDivergenceSync({
          plan: prep.relaxedDivergencePlan,
          solver: prep.plan.primary,
          solverMode: prep.plan.mode,
          secondarySolver: prep.plan.secondary,
          crosscheckSolver: prep.crosscheckSolver,
          timeoutMs: prep.timeoutMs,
          rlimit: prep.rlimit,
        })
      : null;
  const finalVerdict = computeFinalVerdict(prep, batch);
  const resolvedPathCoverage =
    prep.pathCoveragePlan !== null &&
    (relaxedDivergence === null || relaxedDivergence.report.status === "independent") &&
    isEligibleForEntryWitness({
      ok: batch.ok,
      verdict: finalVerdict,
      smtOnlyGate: prep.smtOnlyGate,
      vcResults: batch.vcResults,
    })
      ? evaluateEntryWitnessPlanSync({
          plan: prep.pathCoveragePlan,
          sliceOffset: prep.subject.slice_offset,
          solver: prep.plan.primary,
          solverMode: prep.plan.mode,
          secondarySolver: prep.plan.secondary,
          crosscheckSolver: prep.crosscheckSolver,
          timeoutMs: prep.timeoutMs,
          rlimit: prep.rlimit,
        })
      : prep.pathCoverage;
  return attachSmtOnlyDeprecation(
    args,
    formatProveBatch(prep, batch, solvedQueries, resolvedPathCoverage, false, relaxedDivergence),
  );
}

async function runProveAsync(args: readonly string[]): Promise<ExperimentalResult> {
  if (args.indexOf("--equiv-orig") >= 0) {
    return runProveEquivOrig(args);
  }
  const prep = prepareProve(args);
  if (prep.kind === "done") return attachSmtOnlyDeprecation(args, prep.result);
  const solvedQueries: SolvedQueryRecord[] = [...prep.calleeEvidence];
  const batch = await solveVcBatchWithEvidenceAsync({
    solver: prep.plan.primary,
    solverMode: prep.plan.mode,
    secondarySolver: prep.plan.secondary,
    crosscheckSolver: prep.crosscheckSolver,
    jobs: prep.jobs,
    usePersistentZ3: prep.usePersistentZ3,
    vcs: prep.vcs,
    timeoutMs: prep.timeoutMs,
    rlimit: prep.rlimit,
    seed: prep.seed,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: solvedQueries,
  });
  const relaxedDivergence =
    prep.relaxedDivergencePlan !== null && batch.ok
      ? await evaluateRelaxedDivergenceAsync({
          plan: prep.relaxedDivergencePlan,
          solver: prep.plan.primary,
          solverMode: prep.plan.mode,
          secondarySolver: prep.plan.secondary,
          crosscheckSolver: prep.crosscheckSolver,
          timeoutMs: prep.timeoutMs,
          rlimit: prep.rlimit,
          usePersistentZ3: prep.usePersistentZ3,
        })
      : null;
  const finalVerdict = computeFinalVerdict(prep, batch);
  const resolvedPathCoverage =
    prep.pathCoveragePlan !== null &&
    (relaxedDivergence === null || relaxedDivergence.report.status === "independent") &&
    isEligibleForEntryWitness({
      ok: batch.ok,
      verdict: finalVerdict,
      smtOnlyGate: prep.smtOnlyGate,
      vcResults: batch.vcResults,
    })
      ? await evaluateEntryWitnessPlanAsync({
          plan: prep.pathCoveragePlan,
          sliceOffset: prep.subject.slice_offset,
          solver: prep.plan.primary,
          solverMode: prep.plan.mode,
          secondarySolver: prep.plan.secondary,
          crosscheckSolver: prep.crosscheckSolver,
          timeoutMs: prep.timeoutMs,
          rlimit: prep.rlimit,
          usePersistentZ3: prep.usePersistentZ3,
        })
      : prep.pathCoverage;
  return attachSmtOnlyDeprecation(
    args,
    formatProveBatch(prep, batch, solvedQueries, resolvedPathCoverage, false, relaxedDivergence),
  );
}

function prepareProveAll(
  args: readonly string[],
):
  | { kind: "done"; result: ExperimentalResult }
  | {
      kind: "run";
      mode: "manifest" | "dir";
      format: ProveAllOutputFormat;
      targets: ProveAllTargetSpec[];
      dag: Extract<ReturnType<typeof buildProveDag>, { ok: true }>;
      shared: ProveAllSharedOptions;
    } {
  const flags = parseFlags(args);
  const formatRaw = flagValue(flags, "format");
  let format: ProveAllOutputFormat = "json";
  if (formatRaw !== null) {
    if (formatRaw !== "json" && formatRaw !== "ndjson") {
      return { kind: "done", result: usageError("--format must be 'json' or 'ndjson'") };
    }
    format = formatRaw;
  }

  const manifestPath = flagValue(flags, "manifest");
  const dirPath = flagValue(flags, "dir");
  const hasManifest = manifestPath !== null && manifestPath.length > 0;
  const hasDir = dirPath !== null && dirPath.length > 0;
  if (hasManifest === hasDir) {
    return {
      kind: "done",
      result: usageError("prove-all requires exactly one of --manifest <path> or --dir <path>"),
    };
  }

  const jobsRaw = flagValue(flags, "jobs");
  let jobs = defaultProveAllJobs();
  if (jobsRaw !== null) {
    const parsedJ = Number(jobsRaw);
    if (!Number.isInteger(parsedJ) || parsedJ < 1 || parsedJ > 32) {
      return { kind: "done", result: usageError("--jobs must be an integer in [1, 32]") };
    }
    jobs = parsedJ;
  }

  const solverRaw = flagValue(flags, "solver");
  if (
    solverRaw !== null &&
    solverRaw !== "none" &&
    solverRaw !== "z3" &&
    solverRaw !== "bitwuzla" &&
    solverRaw !== "cvc5" &&
    solverRaw !== "portfolio" &&
    solverRaw !== "auto"
  ) {
    return {
      kind: "done",
      result: usageError("--solver must be one of none, z3, bitwuzla, cvc5, portfolio, auto"),
    };
  }
  const crosscheckSolver = flags.some((f) => f.name === "crosscheck-solver");
  if (crosscheckSolver && solverRaw === "none") {
    return {
      kind: "done",
      result: usageError("--crosscheck-solver cannot be combined with --solver none"),
    };
  }

  const timeoutRaw = flagValue(flags, "timeout-ms");
  if (timeoutRaw !== null) {
    const parsedT = Number(timeoutRaw);
    if (!Number.isFinite(parsedT) || parsedT < 100 || parsedT > MAX_SOLVER_TIMEOUT_MS) {
      return { kind: "done", result: usageError(`--timeout-ms must be in [100, ${String(MAX_SOLVER_TIMEOUT_MS)}]`) };
    }
  }
  const rlimitRaw = flagValue(flags, "rlimit");
  if (rlimitRaw !== null) {
    const parsedR = Number(rlimitRaw);
    if (!Number.isInteger(parsedR) || parsedR < MIN_SOLVER_RLIMIT || parsedR > MAX_SOLVER_RLIMIT) {
      return {
        kind: "done",
        result: usageError(`--rlimit must be an integer in [${String(MIN_SOLVER_RLIMIT)}, ${String(MAX_SOLVER_RLIMIT)}]`),
      };
    }
  }
  const cacheMaxMbRaw = flagValue(flags, "cache-max-mb");
  if (cacheMaxMbRaw !== null) {
    const parsedMb = Number(cacheMaxMbRaw);
    if (!Number.isInteger(parsedMb) || parsedMb < 1 || parsedMb > 10_240) {
      return { kind: "done", result: usageError("--cache-max-mb must be an integer in [1, 10240]") };
    }
  }

  const ndjsonRefusal = (code: string, message: string, cycleIds?: string[]): ExperimentalResult => {
    const ev: ProveAllStreamEvent =
      cycleIds !== undefined
        ? { schema: PROVE_ALL_EVENT_SCHEMA, event: "error", ok: false, code, message, cycle_ids: cycleIds }
        : { schema: PROVE_ALL_EVENT_SCHEMA, event: "error", ok: false, code, message };
    return { status: EXIT_REFUSED, report: null, json: null, text: formatProveAllEventJson(ev), error: "" };
  };

  const mode: "manifest" | "dir" = hasManifest ? "manifest" : "dir";
  const loaded = hasManifest
    ? loadProveAllManifest(manifestPath as string)
    : discoverProveAllTargetsInDir(dirPath as string, flagValue(flags, "arch"), flagValue(flags, "target"));
  if (!loaded.ok) {
    return {
      kind: "done",
      result:
        format === "ndjson"
          ? ndjsonRefusal(loaded.code, loaded.message)
          : jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: loaded.code, message: loaded.message })),
    };
  }
  if (loaded.targets.length === 0) {
    return {
      kind: "done",
      result:
        format === "ndjson"
          ? ndjsonRefusal("prove-all-no-targets", "no proveable targets discovered")
          : jsonOut(
              EXIT_REFUSED,
              JSON.stringify({ ok: false, code: "prove-all-no-targets", message: "no proveable targets discovered" }),
            ),
    };
  }

  const dag = buildProveDag(loaded.targets);
  if (!dag.ok) {
    return {
      kind: "done",
      result:
        format === "ndjson"
          ? ndjsonRefusal(dag.code, dag.message, dag.cycleIds)
          : jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                code: dag.code,
                message: dag.message,
                cycle_ids: dag.cycleIds,
              }),
            ),
    };
  }

  const shared: ProveAllSharedOptions = {
    solver: solverRaw,
    crosscheckSolver,
    timeoutMs: timeoutRaw,
    rlimit: rlimitRaw,
    noCache: flags.some((f) => f.name === "no-cache"),
    cacheDir: flagValue(flags, "cache-dir"),
    cacheMaxMb: cacheMaxMbRaw,
    noPersistentZ3: flags.some((f) => f.name === "no-persistent-z3"),
    jobs,
    failFast: flags.some((f) => f.name === "fail-fast"),
  };

  return { kind: "run", mode, format, targets: loaded.targets, dag, shared };
}

function runProveAll(_args: readonly string[]): ExperimentalResult {
  return usageError("prove-all requires async CLI dispatch");
}

async function runProveAllAsync(args: readonly string[]): Promise<ExperimentalResult> {
  const prep = prepareProveAll(args);
  if (prep.kind === "done") return prep.result;
  if (prep.format === "ndjson") {
    const report = await executeProveAllDag(prep.targets, prep.dag, prep.mode, prep.shared, runProveAsync, (ev) => {
      process.stdout.write(formatProveAllEventJson(ev) + "\n");
    });
    return { status: report.ok ? EXIT_OK : EXIT_REFUSED, report: null, json: null, text: null, error: "" };
  }
  const report = await executeProveAllDag(prep.targets, prep.dag, prep.mode, prep.shared, runProveAsync);
  return jsonOut(report.ok ? EXIT_OK : EXIT_REFUSED, JSON.stringify(report));
}

function runScaffold(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const targetRaw = flagValue(flags, "target") ?? "linux-x86_64";
  if (targetRaw !== "linux-x86_64" && targetRaw !== "linux-aarch64") {
    return usageError("scaffold --target must be 'linux-x86_64' or 'linux-aarch64'");
  }
  const target: "linux-x86_64" | "linux-aarch64" = targetRaw;

  const dirPath = flagValue(flags, "dir");
  let hexPath = flagValue(flags, "hex");
  let specPath = flagValue(flags, "spec");
  let contractPath = flagValue(flags, "contract");

  if (dirPath !== null && dirPath.length > 0) {
    const disc = discoverAnatomyProofTarget({
      dir: dirPath,
      hexPath,
      specPath,
      contractPath,
      hintsPath: null,
      arch: flagValue(flags, "arch") ?? (target === "linux-aarch64" ? "aarch64" : "x86_64"),
      routine: flagValue(flags, "routine"),
    });
    if (!disc.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: disc.code, message: disc.message }));
    }
    hexPath = disc.hexPath;
    specPath = disc.specPath;
    contractPath = disc.contractPath;
  }

  if (hexPath === null || hexPath.length === 0) {
    return usageError("scaffold requires --hex <path> (or --dir <path>)");
  }

  const profileRaw = flagValue(flags, "profile");
  let profile: LeafProfile = target === "linux-aarch64" ? LEAF_ARM64_PROFILE : FUNC_V2_PROFILE;
  if (profileRaw !== null && profileRaw.length > 0) {
    const found = target === "linux-aarch64" ? arm64ProfileById(profileRaw) : profileById(profileRaw);
    if (found === null) {
      return usageError(`unknown ${target} profile '${profileRaw}'`);
    }
    profile = found;
  }

  const offRes = parseNonNegIntFlag(flagValue(flags, "offset"), "offset");
  if (!offRes.ok) return offRes.result;
  const lenRes = parseNonNegIntFlag(flagValue(flags, "length"), "length");
  if (!lenRes.ok) return lenRes.result;

  const start = offRes.value ?? 0;
  if (lenRes.value !== null && lenRes.value > profile.maxLeafBytes) {
    return jsonOut(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: "capacity-overflow",
        message: `requested length ${String(lenRes.value)} exceeds profile ${profile.id} maximum of ${String(profile.maxLeafBytes)} bytes`,
      }),
    );
  }
  const maxSliceFileBytes = Math.max(profile.maxLeafBytes, 65_536);
  if (start > maxSliceFileBytes) {
    return jsonOut(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: "capacity-overflow",
        message: `requested offset ${String(start)} exceeds scaffold maximum hex image bound of ${String(maxSliceFileBytes)} bytes`,
      }),
    );
  }
  const maxGapExpandBytes =
    offRes.value === null && lenRes.value === null ? profile.maxLeafBytes : maxSliceFileBytes;

  const hexFile = readBoundedUtf8(hexPath, "hex");
  if (!hexFile.ok) return hexFile.result;
  const parsedHex = parseHexWithGaps(hexFile.text, hexPath, maxGapExpandBytes);
  if (!parsedHex.ok) {
    return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hex-invalid", message: parsedHex.error.message }));
  }

  const hexBytes = parsedHex.map.bytes;
  const end = lenRes.value !== null ? start + lenRes.value : hexBytes.length;
  if (start > hexBytes.length || end > hexBytes.length || end <= start) {
    return jsonOut(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: "slice-out-of-range",
        message: `slice [${String(start)}, ${String(end)}) is outside hex length ${String(hexBytes.length)}`,
      }),
    );
  }
  if (end - start > profile.maxLeafBytes) {
    return jsonOut(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: "capacity-overflow",
        message: `routine is ${String(end - start)} bytes; profile ${profile.id} maximum is ${String(profile.maxLeafBytes)}`,
      }),
    );
  }
  const routineBytes = hexBytes.slice(start, end);

  let contractText: string | null = null;
  let parsedContract: RoutineContract | null = null;
  if (contractPath !== null && contractPath.length > 0) {
    const cf = readBoundedContractUtf8(contractPath, flagValue(flags, "target"));
    if (!cf.ok) return cf.result;
    contractText = cf.text;
    const cj = parseJson(cf.text);
    if (!cj.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-json-invalid", message: cj.message }));
    }
    const cv = validateContract(cj.value);
    if (!cv.ok) {
      const msg = cv.errors.length > 0 ? `${cv.errors[0]!.path}: ${cv.errors[0]!.message}` : "invalid contract";
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-invalid", message: msg }));
    }
    parsedContract = cv.value;
  }

  let parsedSpec: RoutineSpec | null = null;
  if (specPath !== null && specPath.length > 0) {
    const sf = readBoundedUtf8(specPath, "spec");
    if (!sf.ok) return sf.result;
    const sv = parseAndValidateSpec(sf.text, contractText);
    if (!sv.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: sv.code, message: sv.message }));
    }
    parsedSpec = sv.spec;
  }

  const built = buildProofScaffold({
    target,
    bytes: routineBytes,
    spec: parsedSpec,
    contract: parsedContract,
    profile,
  });
  if (!built.ok) {
    return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: built.code, message: built.message }));
  }
  return jsonOut(EXIT_OK, JSON.stringify(built.report));
}

function runVerifyReceipt(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const receiptPath = flagValue(flags, "receipt");
  if (receiptPath === null || receiptPath.length === 0) {
    return usageError("verify-receipt requires --receipt <path>");
  }
  const dirPath = flagValue(flags, "dir");
  let hexPath = flagValue(flags, "hex");
  let wasmPath = flagValue(flags, "wasm");
  let specPath = flagValue(flags, "spec");
  let contractPath = flagValue(flags, "contract");
  let hintsPath = flagValue(flags, "hints");
  const keyPath = flagValue(flags, "key");

  if (dirPath !== null && dirPath.length > 0) {
    const disc = discoverAnatomyProofTarget({
      dir: dirPath,
      hexPath,
      specPath,
      contractPath,
      hintsPath,
      arch: flagValue(flags, "arch"),
      routine: flagValue(flags, "routine"),
    });
    if (!disc.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: disc.code, message: disc.message }));
    }
    if (disc.hexPath.endsWith(".wasm")) {
      wasmPath = disc.hexPath;
    } else {
      hexPath = disc.hexPath;
    }
    specPath = disc.specPath;
    contractPath = disc.contractPath;
    hintsPath = disc.hintsPath;
  }

  const stmtFlags = flags.filter((f) => f.name === "expected-statement-id");
  let expectedStatementId: string | null = null;
  if (stmtFlags.length > 1) {
    return usageError("verify-receipt accepts at most one --expected-statement-id <sha256:...>");
  }
  if (stmtFlags.length === 1) {
    const rawVal = stmtFlags[0]!.value;
    if (rawVal === null || rawVal.length === 0) {
      return usageError("verify-receipt --expected-statement-id requires a non-empty sha256:<64 hex> value");
    }
    expectedStatementId = rawVal;
  }

  const policyFlags = flags.filter((f) => f.name === "policy");
  let policy: DeployablePolicyId | null = null;
  if (policyFlags.length > 1) {
    return usageError("verify-receipt accepts at most one --policy <local-replay|conditional-release|deployed-execution>");
  }
  if (policyFlags.length === 1) {
    const rawPolicy = policyFlags[0]!.value;
    if (rawPolicy === null || rawPolicy.length === 0 || !isDeployablePolicyId(rawPolicy)) {
      return usageError(
        `verify-receipt --policy must be one of local-replay, conditional-release, deployed-execution; got '${rawPolicy ?? ""}'`,
      );
    }
    policy = rawPolicy;
  }

  const requireFunctional = flags.some((f) => f.name === "require-functional");
  const requireConstantTime = flags.some((f) => f.name === "require-ct");
  const requireSecretErasure = flags.some((f) => f.name === "require-secret-erasure");
  if ((requireFunctional || requireConstantTime || requireSecretErasure) && policy === null) {
    return usageError("verify-receipt --require-functional, --require-ct, and --require-secret-erasure require --policy <id>");
  }

  const hwFlags = flags.filter((f) => f.name === "hw-attestation");
  let hwAttestationPath: string | null = null;
  if (hwFlags.length > 1) {
    return usageError("verify-receipt accepts at most one --hw-attestation <path>");
  }
  if (hwFlags.length === 1) {
    const rawHw = hwFlags[0]!.value;
    if (rawHw === null || rawHw.length === 0) {
      return usageError("verify-receipt --hw-attestation requires a file path");
    }
    hwAttestationPath = rawHw;
  }
  const hwKeyringFlags = flags.filter((f) => f.name === "hw-attestation-keyring");
  let hwAttestationKeyringPath: string | null = null;
  if (hwKeyringFlags.length > 1) {
    return usageError("verify-receipt accepts at most one --hw-attestation-keyring <path>");
  }
  if (hwKeyringFlags.length === 1) {
    const rawKr = hwKeyringFlags[0]!.value;
    if (rawKr === null || rawKr.length === 0) {
      return usageError("verify-receipt --hw-attestation-keyring requires a file path");
    }
    hwAttestationKeyringPath = rawKr;
  }
  const hwClockFlags = flags.filter((f) => f.name === "hw-attestation-clock-utc");
  let hwAttestationClockUtc: string | null = null;
  if (hwClockFlags.length > 1) {
    return usageError("verify-receipt accepts at most one --hw-attestation-clock-utc <utc>");
  }
  if (hwClockFlags.length === 1) {
    const rawClk = hwClockFlags[0]!.value;
    if (rawClk === null || rawClk.length === 0) {
      return usageError("verify-receipt --hw-attestation-clock-utc requires an ISO-8601 UTC timestamp");
    }
    hwAttestationClockUtc = rawClk;
  }
  const requireShstk = flags.some((f) => f.name === "require-shstk");
  const requireIbt = flags.some((f) => f.name === "require-ibt");
  const requireBti = flags.some((f) => f.name === "require-bti");
  const requireDit = flags.some((f) => f.name === "require-dit");
  if ((requireShstk || requireIbt || requireBti || requireDit) && hwAttestationPath === null) {
    return usageError(
      "verify-receipt --require-shstk, --require-ibt, --require-bti, and --require-dit require --hw-attestation <path>",
    );
  }

  const rodataHexFlag = flagValue(flags, "rodata-hex");
  const rodataVaFlag = flagValue(flags, "rodata-va");
  const codeVaFlag = flagValue(flags, "code-va");
  let parsedRodataVa: number | null = null;
  let parsedCodeVa: number | null = null;
  if (rodataHexFlag !== null || rodataVaFlag !== null || codeVaFlag !== null) {
    const parseVa = (raw: string): number | null => {
      const s = raw.trim();
      let n = NaN;
      if (/^0x[0-9a-fA-F]+$/.test(s)) n = parseInt(s.slice(2), 16);
      else if (/^[0-9]+$/.test(s)) n = Number(s);
      return Number.isSafeInteger(n) && n >= 0 ? n : null;
    };
    if (rodataVaFlag !== null) {
      parsedRodataVa = parseVa(rodataVaFlag);
      if (parsedRodataVa === null) {
        return usageError(`verify-receipt: invalid --rodata-va value: ${rodataVaFlag}`);
      }
    }
    if (codeVaFlag !== null) {
      parsedCodeVa = parseVa(codeVaFlag);
      if (parsedCodeVa === null) {
        return usageError(`verify-receipt: invalid --code-va value: ${codeVaFlag}`);
      }
    }
  }

  const res = verifyProofReceiptFile({
    receiptPath,
    hexPath,
    wasmPath,
    specPath,
    contractPath,
    hintsPath,
    keyPath,
    requireTrustedSolver: flags.some((f) => f.name === "require-trusted-solver"),
    disallowCacheHit: flags.some((f) => f.name === "no-cache-hit"),
    allowConditional: flags.some((f) => f.name === "allow-conditional"),
    expectedStatementId,
    policy,
    requireFunctional,
    requireConstantTime,
    requireSecretErasure,
    hwAttestationPath,
    hwAttestationKeyringPath,
    hwAttestationClockUtc,
    requireShstk,
    requireIbt,
    requireBti,
    requireDit,
    rodataHex: rodataHexFlag,
    rodataVa: parsedRodataVa,
    codeVa: parsedCodeVa,
  });
  return jsonOut(res.ok ? EXIT_OK : EXIT_REFUSED, JSON.stringify(res));
}

function finishPromotedResult(result: ExperimentalResult): { status: number; stdout: string; stderr: string } {
  let stdout = "";
  if (result.report !== null) {
    stdout = JSON.stringify(result.report) + "\n";
  } else if (result.json !== undefined && result.json !== null) {
    stdout = result.json.endsWith("\n") ? result.json : result.json + "\n";
  } else if (result.text !== null) {
    stdout = result.text.endsWith("\n") ? result.text : result.text + "\n";
  }
  const stderr = result.error.length > 0 ? (result.error.endsWith("\n") ? result.error : result.error + "\n") : "";
  return { status: result.status, stdout, stderr };
}

function runSpecStrength(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;

  const hintsPath = flagValue(flags, "hints");
  let hints: ProofHints | null = null;
  if (hintsPath !== null && hintsPath.length > 0) {
    const hFile = readBoundedUtf8(hintsPath, "hints");
    if (!hFile.ok) return hFile.result;
    const parsedHints = parseProofHints(hFile.text, loaded.spec.spec);
    if (!parsedHints.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsedHints.code, message: parsedHints.message }));
    }
    hints = parsedHints.hints;
  }

  const solverRaw = flagValue(flags, "solver") ?? "none";
  if (solverRaw !== "none" && solverRaw !== "z3" && solverRaw !== "bitwuzla" && solverRaw !== "cvc5" && solverRaw !== "auto") {
    return usageError(`spec-strength --solver must be none, z3, bitwuzla, cvc5, or auto; got '${solverRaw}'`);
  }
  const timeoutRaw = flagValue(flags, "timeout-ms");
  let timeoutMs = 15_000;
  if (timeoutRaw !== null && timeoutRaw.length > 0) {
    const parsed = Number(timeoutRaw);
    if (!Number.isInteger(parsed) || parsed < 100 || parsed > 60_000) {
      return usageError("spec-strength --timeout-ms must be an integer in [100, 60000]");
    }
    timeoutMs = parsed;
  }
  const rlimitRaw = flagValue(flags, "rlimit");
  let rlimit: number | null = 100_000_000;
  if (rlimitRaw !== null && rlimitRaw.length > 0) {
    const parsed = Number(rlimitRaw);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > MAX_SOLVER_RLIMIT) {
      return usageError(`spec-strength --rlimit must be an integer in [1, ${String(MAX_SOLVER_RLIMIT)}]`);
    }
    rlimit = parsed;
  }
  const allowRelational = flags.some((f) => f.name === "allow-relational");
  const requireTrustedSolver = flags.some((f) => f.name === "require-trusted-solver");
  let effectiveSolver: "none" | "z3" | "bitwuzla" | "cvc5" | "auto" = solverRaw;
  if (requireTrustedSolver && solverRaw !== "none") {
    if (solverRaw === "z3" || solverRaw === "bitwuzla" || solverRaw === "cvc5") {
      const preAttest = attestSolverBinary(solverRaw, null, null);
      if (preAttest.error !== null) {
        return jsonOut(
          EXIT_REFUSED,
          JSON.stringify({ ok: false, code: "prove-solver-attestation-failed", message: preAttest.error }),
        );
      }
      if (!preAttest.trusted) {
        return jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            code: "prove-untrusted-solver",
            message:
              "refusing to run spec-strength with unpinned PATH solver under --require-trusted-solver; pin solver binary path and sha256 in ZEROLANG_SOLVER_CONFIG or ~/.zerolang/solvers.json",
          }),
        );
      }
    } else {
      const z3Pre = attestSolverBinary("z3", null, null);
      const bwPre = attestSolverBinary("bitwuzla", null, null);
      const cvc5Pre = attestSolverBinary("cvc5", null, null);
      if (z3Pre.error === null && z3Pre.trusted) {
        effectiveSolver = "z3";
      } else if (bwPre.error === null && bwPre.trusted) {
        effectiveSolver = "bitwuzla";
      } else if (cvc5Pre.error === null && cvc5Pre.trusted) {
        effectiveSolver = "cvc5";
      } else {
        const preErr = z3Pre.error ?? bwPre.error ?? cvc5Pre.error;
        if (preErr !== null) {
          return jsonOut(
            EXIT_REFUSED,
            JSON.stringify({ ok: false, code: "prove-solver-attestation-failed", message: preErr }),
          );
        }
        return jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            code: "prove-untrusted-solver",
            message:
              "refusing to run spec-strength with unpinned PATH solver under --require-trusted-solver; pin solver binary path and sha256 in ZEROLANG_SOLVER_CONFIG or ~/.zerolang/solvers.json",
          }),
        );
      }
    }
  }
  let contractSideEffectClass: string | null = null;
  if (loaded.contractText !== null) {
    const cParsed = parseJson(loaded.contractText);
    const cObj = cParsed.ok ? asObj(cParsed.value) : null;
    const cMem = cObj !== null ? asObj(objGet(cObj, "memory")) : null;
    contractSideEffectClass = cMem !== null ? asString(objGet(cMem, "side_effect_class")) : null;
  }
  const report = evaluateSpecStrength({
    spec: loaded.spec.spec,
    hints,
    solver: effectiveSolver,
    requireTrustedSolver,
    timeoutMs,
    rlimit,
    allowRelational,
    contractSideEffectClass,
    contractResultCount: loaded.contractResultCount,
  });
  return jsonOut(report.ok ? EXIT_OK : EXIT_REFUSED, JSON.stringify(report));
}

/**
 * Main-CLI dispatcher for the graduated proof commands (`prove`, `prove-all`, `spec-check`,
 * `spec-strength`, `spec-fmt`, `spec-parse`, `spec-eval`, `scaffold`, `verify-receipt`). Emits plain JSON
 * reports without stamping `"experimental": "prove"`.
 */
export async function runPromotedProveCommand(
  command: string,
  rest: readonly string[],
): Promise<{ status: number; stdout: string; stderr: string }> {
  const res =
    command === "prove"
      ? await runProveAsync(rest)
      : command === "prove-all"
        ? await runProveAllAsync(rest)
        : command === "spec-check"
          ? runSpecCheck(rest)
          : command === "spec-strength"
            ? runSpecStrength(rest)
            : command === "spec-fmt"
              ? runSpecFmt(rest)
              : command === "spec-parse"
                ? runSpecParse(rest)
                : command === "spec-eval"
                  ? runSpecEval(rest)
                  : command === "scaffold"
                    ? runScaffold(rest)
                    : runVerifyReceipt(rest);
  return finishPromotedResult(res);
}

export const PROVE_FEATURE: ExperimentalFeature = {
  name: "prove",
  summary: "Check, evaluate, and SMT-prove zerolang-spec-v1 routine specifications",
  commands: [
    {
      name: "spec-check",
      summary: "parse and typecheck a zerolang-spec-v1 spec.json",
      run: runSpecCheck,
    },
    {
      name: "spec-strength",
      summary: "check a zerolang-spec-v1 spec (+ optional hints) for tautologies, determinacy, and per-pointer memory coupling",
      run: runSpecStrength,
    },
    {
      name: "spec-fmt",
      summary: "render a zerolang-spec-v1 spec.json in read-only infix form (or --compact bijective JSON)",
      run: runSpecFmt,
    },
    {
      name: "spec-parse",
      summary: "parse compact bijective expressions or a compact spec back into canonical zerolang-spec-v1 JSON",
      run: runSpecParse,
    },
    {
      name: "spec-eval",
      summary: "concretely evaluate a zerolang-spec-v1 spec against known-answer cases",
      run: runSpecEval,
    },
    {
      name: "prove",
      summary: "emit SMT-LIB2 VCs and discharge functional-correctness proofs over x86-64, aarch64, wasm32, or wasm64 code",
      run: runProve,
      runAsync: runProveAsync,
    },
    {
      name: "prove-all",
      summary: "prove a call-graph DAG of routines bottom-up in one process (--manifest or --dir)",
      run: runProveAll,
      runAsync: runProveAllAsync,
    },
    {
      name: "scaffold",
      summary: "emit a read-only zerolang-proof-hints-v1 template with ABI bindings, loop cutpoints, and ranking seeds",
      run: runScaffold,
    },
    {
      name: "verify-receipt",
      summary: "verify a sealed zerolang-proof-receipt-v2 file against its HMAC key and bound code/spec/contract/hints artifacts",
      run: runVerifyReceipt,
    },
  ],
};
