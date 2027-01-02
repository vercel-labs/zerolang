/**
 * Parameter-independence and divergence checking for WebAssembly Relaxed SIMD
 * (`--wasm-features relaxed-simd`) in `--experimental=prove`.
 *
 * When a WebAssembly routine uses parameterized Relaxed SIMD instructions
 * (such as `f32x4/f64x2.relaxed_madd/nmadd` under `--fp-model ieee`, or
 * integer relaxed ops `i8x16.relaxed_swizzle`, `i*x*.relaxed_laneselect`,
 * `i16x8.relaxed_q15mulr_s`, `i16x8/i32x4.relaxed_dot_i8x16_i7x16*_s`),
 * symbolic execution assigns each instruction site fresh SMT Boolean choice
 * variable(s) representing the allowed hardware behaviors.
 *
 * This module builds and evaluates 2-copy relational SMT-LIB2 divergence
 * queries on shared inputs (`Pre(inputs)`):
 *   - Cross-path branch divergence: two allowed choice assignments reach
 *     different branch arms (`if` / `br_if`).
 *   - Same-path `select` divergence: two allowed choice assignments pick
 *     different arms of a `select` instruction.
 *   - Same-path return divergence: two allowed choice assignments return
 *     different bit-vector results.
 *   - Same-path memory divergence: two allowed choice assignments produce
 *     different bytes at some linear-memory address `wdiv_mem_addr`.
 *   - Same-path trap or cutpoint-handoff divergence.
 *
 * If any query is `sat`, a concrete witness (shared inputs + both choice
 * assignments + diverging outcome) is extracted from the unweakened query
 * and the proof fails closed. If all queries are `unsat`, exact
 * parameter-independence is proved across all allowed choice assignments.
 */
import { createHash } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";

import { parseGetValueOutput } from "./counterexample.ts";
import { smtUsesFloatingPointTheory, upgradeSmtLogicForFp } from "./fp-smt.ts";
import {
  isSolverEligible,
  prepareSmt2ForSolver,
  resolveSolverExecutable,
  runSmt2,
  solverSpawnEnv,
  startSmt2Async,
  type ActiveSolver,
  type AsyncQueryStarter,
  type QueryRunner,
  type SmtCheckResult,
} from "./solver.ts";
import { PersistentZ3Pool } from "./z3-pool.ts";

export type RelaxedChoiceRole =
  | "fma"
  | "fminmax"
  | "fminmax_nan"
  | "trunc"
  | "swizzle"
  | "laneselect"
  | "q15mulr"
  | "idot"
  | "idot_add";

export type RelaxedChoiceSiteInfo = {
  symbol: string;
  mnemonic: string;
  image_offset: number;
  insn_index: number;
  role: RelaxedChoiceRole;
};

export type RelaxedChoiceAssignment = {
  symbol: string;
  mnemonic: string;
  image_offset: number;
  insn_index: number;
  role: RelaxedChoiceRole;
  value: boolean;
  meaning: string;
};

export type RelaxedDivergenceInputValue = {
  name: string;
  symbol: string;
  sort: string;
  value: string;
};

export type RelaxedDivergenceBranchDetail = {
  image_offset: number;
  insn_index: number;
  mnemonic: string;
  arm_a: number;
  arm_b: number;
};

export type RelaxedDivergenceReturnDetail = {
  sort: string;
  value_a: string;
  value_b: string;
};

export type RelaxedDivergenceMemoryDetail = {
  address: string;
  byte_a: string;
  byte_b: string;
};

export type RelaxedDivergenceKind =
  | "branch"
  | "return"
  | "memory"
  | "trap"
  | "cutpoint_state";

export type RelaxedDivergenceWitness = {
  query_name: string;
  query_sha256: string;
  solver: ActiveSolver;
  scope: "entry" | "cutpoint";
  kind: RelaxedDivergenceKind;
  inputs: RelaxedDivergenceInputValue[];
  choice_a: RelaxedChoiceAssignment[];
  choice_b: RelaxedChoiceAssignment[];
  branch: RelaxedDivergenceBranchDetail | null;
  return_diff: RelaxedDivergenceReturnDetail | null;
  memory_diff: RelaxedDivergenceMemoryDetail | null;
};

export type RelaxedDivergenceReport = {
  checked: boolean;
  status: "independent" | "divergent" | "unknown";
  sites: RelaxedChoiceSiteInfo[];
  queries_checked: number;
  witness: RelaxedDivergenceWitness | null;
  detail?: string;
};

export type RelaxedDivergenceParamSymbol = {
  name: string;
  symbol: string;
  sort: string;
};

export type RelaxedDivergenceQueryChoice = {
  site: RelaxedChoiceSiteInfo;
  smtSymbol: string;
};

export type RelaxedDivergenceQuery = {
  name: string;
  smt2: string;
  sha256: string;
  scope: "entry" | "cutpoint";
  kind: RelaxedDivergenceKind;
  branch: RelaxedDivergenceBranchDetail | null;
  returnSort: string | null;
  retSymbolA: string | null;
  retSymbolB: string | null;
  memAddrSymbol: string | null;
  memAddrSort: string | null;
  memByteSymbolA: string | null;
  memByteSymbolB: string | null;
  paramSymbols: readonly RelaxedDivergenceParamSymbol[];
  choicesA: readonly RelaxedDivergenceQueryChoice[];
  choicesB: readonly RelaxedDivergenceQueryChoice[];
  /** Extra `(declare-const ...)` lines added only during `sat` model extraction (e.g. memory loads). */
  extraWitnessDecls: readonly string[];
  /** Extra `(assert ...)` lines added only during `sat` model extraction. */
  extraWitnessAsserts: readonly string[];
  /** Extra witness input descriptors corresponding to `extraWitnessDecls`. */
  extraWitnessInputs: readonly RelaxedDivergenceParamSymbol[];
};

export type RelaxedDivergencePlan = {
  sites: readonly RelaxedChoiceSiteInfo[];
  queries: readonly RelaxedDivergenceQuery[];
  planSha256: string;
};

export type EvaluateRelaxedDivergenceOptions = {
  plan: RelaxedDivergencePlan;
  solver: ActiveSolver;
  solverMode?: "single" | "portfolio";
  secondarySolver?: ActiveSolver | null;
  crosscheckSolver?: boolean;
  timeoutMs: number;
  rlimit?: number | null;
  usePersistentZ3?: boolean;
  runQuery?: QueryRunner;
  startQuery?: AsyncQueryStarter;
};

export type EvaluateRelaxedDivergenceResult = {
  report: RelaxedDivergenceReport;
  disagreement: boolean;
};

const MIN_WITNESS_TIMEOUT_MS = 500;
const MAX_WITNESS_TIMEOUT_MS = 15_000;
const WITNESS_KILL_GRACE_MS = 250;
const MAX_WITNESS_OUTPUT_BYTES = 1_048_576;

export function relaxedChoiceMeaning(role: RelaxedChoiceRole, value: boolean): string {
  switch (role) {
    case "fma":
      return value ? "fused" : "unfused";
    case "fminmax":
      return value ? "x86_order" : "pminmax";
    case "fminmax_nan":
      return value ? "canonical_nan" : "operand_order";
    case "trunc":
      return value ? "indeterminate" : "saturating";
    case "swizzle":
      return value ? "masked_lookup" : "zero";
    case "laneselect":
      return value ? "msb_select" : "bitwise_select";
    case "q15mulr":
      return value ? "wrap_int16_min" : "saturate_int16_max";
    case "idot":
      return value ? "signed_i8" : "unsigned_u8";
    case "idot_add":
      return value ? "saturate_i16" : "exact_i32";
  }
}

export function sha256SmtText(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Extracts symbol names from SMT-LIB2 `(declare-const <name> <sort>)` lines.
 */
export function extractDeclaredConstNames(decls: readonly string[]): string[] {
  const out: string[] = [];
  const prefix = "(declare-const ";
  for (let i = 0; i < decls.length; i++) {
    const line = (decls[i] as string).trim();
    if (!line.startsWith(prefix)) continue;
    let pos = prefix.length;
    while (pos < line.length && line.charCodeAt(pos) <= 32) pos += 1;
    const start = pos;
    while (pos < line.length) {
      const ch = line.charCodeAt(pos);
      if (ch <= 32 || ch === 40 || ch === 41) break;
      pos += 1;
    }
    if (pos > start) {
      out.push(line.slice(start, pos));
    }
  }
  return out;
}

/**
 * Token-boundary S-expression symbol renamer. Replaces every exact identifier token
 * present in `renameMap` without touching substrings, hex/bit literals, or delimiters.
 */
export function renameSmtSymbols(expr: string, renameMap: ReadonlyMap<string, string>): string {
  if (renameMap.size === 0 || expr.length === 0) return expr;
  let out = "";
  let pos = 0;
  const n = expr.length;
  while (pos < n) {
    const ch = expr.charCodeAt(pos);
    if (ch <= 32 || ch === 40 || ch === 41) {
      out += expr.charAt(pos);
      pos += 1;
      continue;
    }
    const start = pos;
    while (pos < n) {
      const c = expr.charCodeAt(pos);
      if (c <= 32 || c === 40 || c === 41) break;
      pos += 1;
    }
    const tok = expr.slice(start, pos);
    const rep = renameMap.get(tok);
    out += rep !== undefined ? rep : tok;
  }
  return out;
}

/**
 * Ensures `(set-option :produce-models true)` appears before `(set-logic ...)` when
 * upgrading a model-extraction query for floating-point theory.
 */
function prepareModelQuerySmt2(rawLines: readonly string[]): string {
  const joined = rawLines.join("\n") + "\n";
  if (!smtUsesFloatingPointTheory(joined)) {
    return joined;
  }
  const upgraded = upgradeSmtLogicForFp(joined);
  // Move any leading `(set-logic ...)` line after `(set-option :produce-models true)` for strict SMT-LIB2 order.
  const lines = upgraded.split("\n");
  let logicIdx = -1;
  let optIdx = -1;
  for (let i = 0; i < lines.length; i++) {
    const t = (lines[i] as string).trim();
    if (logicIdx < 0 && t.startsWith("(set-logic ")) logicIdx = i;
    if (optIdx < 0 && t.startsWith("(set-option :produce-models ")) optIdx = i;
  }
  if (logicIdx >= 0 && optIdx > logicIdx) {
    const optLine = lines[optIdx] as string;
    lines.splice(optIdx, 1);
    lines.splice(logicIdx, 0, optLine);
    return lines.join("\n");
  }
  return upgraded;
}

export function buildDivergenceWitnessQuery(q: RelaxedDivergenceQuery): {
  smt2: string;
  symbolSorts: Map<string, string>;
} {
  const baseLines = q.smt2.trimEnd().split("\n");
  const outLines: string[] = [];
  let sawProduceModels = false;
  let checkSatPos = -1;
  for (let i = 0; i < baseLines.length; i++) {
    const line = baseLines[i] as string;
    const trimmed = line.trim();
    if (trimmed === "(set-option :produce-models false)" || trimmed === "(set-option :produce-models true)") {
      outLines.push("(set-option :produce-models true)");
      sawProduceModels = true;
      continue;
    }
    if (trimmed === "(check-sat)") {
      checkSatPos = outLines.length;
    }
    outLines.push(line);
  }
  if (!sawProduceModels) {
    outLines.unshift("(set-option :produce-models true)");
    if (checkSatPos >= 0) checkSatPos += 1;
  }

  const insertAt = checkSatPos >= 0 ? checkSatPos : outLines.length;
  const injected: string[] = [];
  for (let i = 0; i < q.extraWitnessDecls.length; i++) {
    injected.push(q.extraWitnessDecls[i] as string);
  }
  for (let i = 0; i < q.extraWitnessAsserts.length; i++) {
    injected.push(q.extraWitnessAsserts[i] as string);
  }
  let mergedLines: string[];
  if (injected.length > 0) {
    mergedLines = [];
    for (let i = 0; i < insertAt; i++) mergedLines.push(outLines[i] as string);
    for (let i = 0; i < injected.length; i++) mergedLines.push(injected[i] as string);
    for (let i = insertAt; i < outLines.length; i++) mergedLines.push(outLines[i] as string);
  } else {
    mergedLines = outLines;
  }

  const symbolSorts = new Map<string, string>();
  const querySyms: string[] = [];
  const addSym = (sym: string | null, sort: string | null): void => {
    if (sym === null || sort === null || symbolSorts.has(sym)) return;
    symbolSorts.set(sym, sort);
    querySyms.push(sym);
  };

  for (let i = 0; i < q.paramSymbols.length; i++) {
    const p = q.paramSymbols[i] as RelaxedDivergenceParamSymbol;
    addSym(p.symbol, p.sort);
  }
  for (let i = 0; i < q.extraWitnessInputs.length; i++) {
    const p = q.extraWitnessInputs[i] as RelaxedDivergenceParamSymbol;
    addSym(p.symbol, p.sort);
  }
  for (let i = 0; i < q.choicesA.length; i++) {
    addSym((q.choicesA[i] as RelaxedDivergenceQueryChoice).smtSymbol, "Bool");
  }
  for (let i = 0; i < q.choicesB.length; i++) {
    addSym((q.choicesB[i] as RelaxedDivergenceQueryChoice).smtSymbol, "Bool");
  }
  addSym(q.retSymbolA, q.returnSort);
  addSym(q.retSymbolB, q.returnSort);
  addSym(q.memAddrSymbol, q.memAddrSort);
  addSym(q.memByteSymbolA, "(_ BitVec 8)");
  addSym(q.memByteSymbolB, "(_ BitVec 8)");

  if (querySyms.length > 0) {
    mergedLines.push("(get-value (" + querySyms.join(" ") + "))");
  }

  return {
    smt2: prepareModelQuerySmt2(mergedLines),
    symbolSorts,
  };
}

function modelArgv(solver: ActiveSolver, budgetMs: number): string[] {
  if (solver === "z3") {
    return ["-in", "-smt2", "-t:" + String(budgetMs)];
  }
  if (solver === "bitwuzla") {
    return ["--lang", "smt2", "--bv-output-format", "16", "--time-limit", String(budgetMs)];
  }
  return ["--lang", "smt2", "--tlimit-per=" + String(budgetMs), "--seed=0"];
}

function clampWitnessTimeout(timeoutMs: number): number {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return MIN_WITNESS_TIMEOUT_MS;
  const rounded = Math.floor(timeoutMs);
  if (rounded < MIN_WITNESS_TIMEOUT_MS) return MIN_WITNESS_TIMEOUT_MS;
  if (rounded > MAX_WITNESS_TIMEOUT_MS) return MAX_WITNESS_TIMEOUT_MS;
  return rounded;
}

function buildWitnessFromValues(
  q: RelaxedDivergenceQuery,
  solver: ActiveSolver,
  valMap: ReadonlyMap<string, string>,
): RelaxedDivergenceWitness | null {
  const inputs: RelaxedDivergenceInputValue[] = [];
  for (let i = 0; i < q.paramSymbols.length; i++) {
    const p = q.paramSymbols[i] as RelaxedDivergenceParamSymbol;
    const v = valMap.get(p.symbol);
    if (v === undefined) return null;
    inputs.push({ name: p.name, symbol: p.symbol, sort: p.sort, value: v });
  }
  for (let i = 0; i < q.extraWitnessInputs.length; i++) {
    const p = q.extraWitnessInputs[i] as RelaxedDivergenceParamSymbol;
    const v = valMap.get(p.symbol);
    if (v === undefined) continue;
    inputs.push({ name: p.name, symbol: p.symbol, sort: p.sort, value: v });
  }

  const choiceA: RelaxedChoiceAssignment[] = [];
  for (let i = 0; i < q.choicesA.length; i++) {
    const c = q.choicesA[i] as RelaxedDivergenceQueryChoice;
    const raw = valMap.get(c.smtSymbol);
    if (raw !== "true" && raw !== "false") return null;
    const boolVal = raw === "true";
    choiceA.push({
      symbol: c.site.symbol,
      mnemonic: c.site.mnemonic,
      image_offset: c.site.image_offset,
      insn_index: c.site.insn_index,
      role: c.site.role,
      value: boolVal,
      meaning: relaxedChoiceMeaning(c.site.role, boolVal),
    });
  }

  const choiceB: RelaxedChoiceAssignment[] = [];
  for (let i = 0; i < q.choicesB.length; i++) {
    const c = q.choicesB[i] as RelaxedDivergenceQueryChoice;
    const raw = valMap.get(c.smtSymbol);
    if (raw !== "true" && raw !== "false") return null;
    const boolVal = raw === "true";
    choiceB.push({
      symbol: c.site.symbol,
      mnemonic: c.site.mnemonic,
      image_offset: c.site.image_offset,
      insn_index: c.site.insn_index,
      role: c.site.role,
      value: boolVal,
      meaning: relaxedChoiceMeaning(c.site.role, boolVal),
    });
  }

  let returnDiff: RelaxedDivergenceReturnDetail | null = null;
  if (q.returnSort !== null && q.retSymbolA !== null && q.retSymbolB !== null) {
    const va = valMap.get(q.retSymbolA);
    const vb = valMap.get(q.retSymbolB);
    if (va !== undefined && vb !== undefined && (q.kind === "return" || va !== vb)) {
      returnDiff = { sort: q.returnSort, value_a: va, value_b: vb };
    }
  }

  let memoryDiff: RelaxedDivergenceMemoryDetail | null = null;
  if (q.memAddrSymbol !== null && q.memByteSymbolA !== null && q.memByteSymbolB !== null) {
    const addr = valMap.get(q.memAddrSymbol);
    const ba = valMap.get(q.memByteSymbolA);
    const bb = valMap.get(q.memByteSymbolB);
    if (addr !== undefined && ba !== undefined && bb !== undefined) {
      memoryDiff = { address: addr, byte_a: ba, byte_b: bb };
    }
  }

  return {
    query_name: q.name,
    query_sha256: q.sha256,
    solver,
    scope: q.scope,
    kind: q.kind,
    inputs,
    choice_a: choiceA,
    choice_b: choiceB,
    branch: q.branch,
    return_diff: returnDiff,
    memory_diff: memoryDiff,
  };
}

function extractDivergenceWitnessSync(
  q: RelaxedDivergenceQuery,
  solver: ActiveSolver,
  timeoutMs: number,
): RelaxedDivergenceWitness | null {
  const effectiveSolver: ActiveSolver =
    isSolverEligible(solver, q.smt2) ? solver : "z3";
  const exe = resolveSolverExecutable(effectiveSolver);
  if (exe === null) return null;
  const plan = buildDivergenceWitnessQuery(q);
  const budgetMs = clampWitnessTimeout(timeoutMs);
  const effectiveSmt2 = prepareSmt2ForSolver(effectiveSolver, plan.smt2);
  const res = spawnSync(exe, modelArgv(effectiveSolver, budgetMs), {
    cwd: tmpdir(),
    env: solverSpawnEnv(),
    input: effectiveSmt2,
    encoding: "utf8",
    timeout: budgetMs + WITNESS_KILL_GRACE_MS,
    maxBuffer: MAX_WITNESS_OUTPUT_BYTES,
    windowsHide: true,
  });
  if (res.error || res.signal !== null || res.status !== 0) return null;
  const parsed = parseGetValueOutput(res.stdout ?? "", plan.symbolSorts);
  if (parsed === null) return null;
  const valMap = new Map<string, string>();
  for (let i = 0; i < parsed.length; i++) {
    const item = parsed[i]!;
    valMap.set(item.name, item.value);
  }
  return buildWitnessFromValues(q, effectiveSolver, valMap);
}

function extractDivergenceWitnessAsync(
  q: RelaxedDivergenceQuery,
  solver: ActiveSolver,
  timeoutMs: number,
): Promise<RelaxedDivergenceWitness | null> {
  const effectiveSolver: ActiveSolver =
    isSolverEligible(solver, q.smt2) ? solver : "z3";
  const exe = resolveSolverExecutable(effectiveSolver);
  if (exe === null) return Promise.resolve(null);
  const plan = buildDivergenceWitnessQuery(q);
  const budgetMs = clampWitnessTimeout(timeoutMs);
  const effectiveSmt2 = prepareSmt2ForSolver(effectiveSolver, plan.smt2);

  return new Promise<RelaxedDivergenceWitness | null>((resolvePromise) => {
    let settled = false;
    let stdout = "";
    let stdoutBytes = 0;
    let overflowed = false;

    const child = spawn(exe, modelArgv(effectiveSolver, budgetMs), {
      cwd: tmpdir(),
      env: solverSpawnEnv(),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // Ignore already exited
      }
      resolvePromise(null);
    }, budgetMs + WITNESS_KILL_GRACE_MS);

    const finish = (witness: RelaxedDivergenceWitness | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise(witness);
    };

    if (child.stdout !== null) {
      child.stdout.on("data", (chunk: Buffer) => {
        stdoutBytes += chunk.length;
        if (stdoutBytes > MAX_WITNESS_OUTPUT_BYTES) {
          overflowed = true;
          try {
            child.kill("SIGKILL");
          } catch {
            // Ignore
          }
          finish(null);
          return;
        }
        stdout += chunk.toString("utf8");
      });
    }
    if (child.stderr !== null) {
      child.stderr.on("data", (_chunk: Buffer) => {
        // Drain stderr so the solver never blocks on pipe backpressure.
      });
    }
    if (child.stdin !== null) {
      child.stdin.on("error", () => {
        // Ignore EPIPE when solver closes stdin early.
      });
      child.stdin.end(effectiveSmt2);
    }
    child.on("error", () => finish(null));
    child.on("close", (code: number | null, signal: NodeJS.Signals | null) => {
      if (overflowed || signal !== null || code !== 0) {
        finish(null);
        return;
      }
      const parsed = parseGetValueOutput(stdout, plan.symbolSorts);
      if (parsed === null) {
        finish(null);
        return;
      }
      const valMap = new Map<string, string>();
      for (let i = 0; i < parsed.length; i++) {
        const item = parsed[i]!;
        valMap.set(item.name, item.value);
      }
      finish(buildWitnessFromValues(q, effectiveSolver, valMap));
    });
  });
}

type SingleDivSolveOutcome = {
  status: "sat" | "unsat" | "unknown";
  decisiveSolver: ActiveSolver;
  disagreement: boolean;
  detail?: string;
};

function canUseSolverOnSmt2(solver: ActiveSolver, smt2: string): boolean {
  return isSolverEligible(solver, smt2);
}

function solveDivQuerySync(
  smt2: string,
  opts: EvaluateRelaxedDivergenceOptions,
): SingleDivSolveOutcome {
  const runner: QueryRunner = opts.runQuery ?? runSmt2;
  const solverMode = opts.solverMode ?? "single";
  const secondary = opts.secondarySolver ?? null;
  const crosscheck = opts.crosscheckSolver === true;
  const rlimit = opts.rlimit ?? null;

  const primaryEligible = canUseSolverOnSmt2(opts.solver, smt2);
  const secondaryEligible = secondary !== null && canUseSolverOnSmt2(secondary, smt2);

  const primarySolver: ActiveSolver | null = primaryEligible
    ? opts.solver
    : secondaryEligible
      ? secondary
      : null;

  if (primarySolver === null) {
    return {
      status: "unknown",
      decisiveSolver: opts.solver,
      disagreement: false,
      detail: `solver '${opts.solver}' cannot solve relaxed-divergence query`,
    };
  }

  const r1: SmtCheckResult = runner(primarySolver, smt2, opts.timeoutMs, rlimit);
  const s1: "sat" | "unsat" | "unknown" = r1.status === "sat" || r1.status === "unsat" ? r1.status : "unknown";

  if (crosscheck && secondary !== null && secondary !== primarySolver && secondaryEligible) {
    const r2: SmtCheckResult = runner(secondary, smt2, opts.timeoutMs, rlimit);
    const s2: "sat" | "unsat" | "unknown" = r2.status === "sat" || r2.status === "unsat" ? r2.status : "unknown";
    if ((s1 === "sat" && s2 === "unsat") || (s1 === "unsat" && s2 === "sat")) {
      return {
        status: "unknown",
        decisiveSolver: primarySolver,
        disagreement: true,
        detail: `solver disagreement between ${primarySolver} (${s1}) and ${secondary} (${s2})`,
      };
    }
    if (s1 === "sat" && s2 === "sat") {
      return { status: "sat", decisiveSolver: primarySolver, disagreement: false };
    }
    if (s1 === "unsat" && s2 === "unsat") {
      return { status: "unsat", decisiveSolver: primarySolver, disagreement: false };
    }
    return {
      status: "unknown",
      decisiveSolver: primarySolver,
      disagreement: false,
      detail: r1.detail || r2.detail || "crosscheck inconclusive",
    };
  }

  if (s1 === "sat" || s1 === "unsat") {
    return { status: s1, decisiveSolver: primarySolver, disagreement: false };
  }

  if (solverMode === "portfolio" && secondary !== null && secondary !== primarySolver && secondaryEligible) {
    const r2: SmtCheckResult = runner(secondary, smt2, opts.timeoutMs, rlimit);
    const s2: "sat" | "unsat" | "unknown" = r2.status === "sat" || r2.status === "unsat" ? r2.status : "unknown";
    return {
      status: s2,
      decisiveSolver: secondary,
      disagreement: false,
      detail: s2 === "unknown" ? (r2.detail || r1.detail) : undefined,
    };
  }

  return {
    status: "unknown",
    decisiveSolver: primarySolver,
    disagreement: false,
    detail: r1.detail || `solver returned ${r1.status}`,
  };
}

async function solveDivQueryAsync(
  smt2: string,
  opts: EvaluateRelaxedDivergenceOptions,
  starter: AsyncQueryStarter,
): Promise<SingleDivSolveOutcome> {
  const solverMode = opts.solverMode ?? "single";
  const secondary = opts.secondarySolver ?? null;
  const crosscheck = opts.crosscheckSolver === true;
  const rlimit = opts.rlimit ?? null;

  const primaryEligible = canUseSolverOnSmt2(opts.solver, smt2);
  const secondaryEligible = secondary !== null && canUseSolverOnSmt2(secondary, smt2);

  const primarySolver: ActiveSolver | null = primaryEligible
    ? opts.solver
    : secondaryEligible
      ? secondary
      : null;

  if (primarySolver === null) {
    return {
      status: "unknown",
      decisiveSolver: opts.solver,
      disagreement: false,
      detail: `solver '${opts.solver}' cannot solve relaxed-divergence query`,
    };
  }

  const r1: SmtCheckResult = await starter(primarySolver, smt2, opts.timeoutMs, rlimit).promise;
  const s1: "sat" | "unsat" | "unknown" = r1.status === "sat" || r1.status === "unsat" ? r1.status : "unknown";

  if (crosscheck && secondary !== null && secondary !== primarySolver && secondaryEligible) {
    const r2: SmtCheckResult = await starter(secondary, smt2, opts.timeoutMs, rlimit).promise;
    const s2: "sat" | "unsat" | "unknown" = r2.status === "sat" || r2.status === "unsat" ? r2.status : "unknown";
    if ((s1 === "sat" && s2 === "unsat") || (s1 === "unsat" && s2 === "sat")) {
      return {
        status: "unknown",
        decisiveSolver: primarySolver,
        disagreement: true,
        detail: `solver disagreement between ${primarySolver} (${s1}) and ${secondary} (${s2})`,
      };
    }
    if (s1 === "sat" && s2 === "sat") {
      return { status: "sat", decisiveSolver: primarySolver, disagreement: false };
    }
    if (s1 === "unsat" && s2 === "unsat") {
      return { status: "unsat", decisiveSolver: primarySolver, disagreement: false };
    }
    return {
      status: "unknown",
      decisiveSolver: primarySolver,
      disagreement: false,
      detail: r1.detail || r2.detail || "crosscheck inconclusive",
    };
  }

  if (s1 === "sat" || s1 === "unsat") {
    return { status: s1, decisiveSolver: primarySolver, disagreement: false };
  }

  if (solverMode === "portfolio" && secondary !== null && secondary !== primarySolver && secondaryEligible) {
    const r2: SmtCheckResult = await starter(secondary, smt2, opts.timeoutMs, rlimit).promise;
    const s2: "sat" | "unsat" | "unknown" = r2.status === "sat" || r2.status === "unsat" ? r2.status : "unknown";
    return {
      status: s2,
      decisiveSolver: secondary,
      disagreement: false,
      detail: s2 === "unknown" ? (r2.detail || r1.detail) : undefined,
    };
  }

  return {
    status: "unknown",
    decisiveSolver: primarySolver,
    disagreement: false,
    detail: r1.detail || `solver returned ${r1.status}`,
  };
}

/**
 * Evaluates a `RelaxedDivergencePlan` synchronously.
 */
export function evaluateRelaxedDivergenceSync(
  opts: EvaluateRelaxedDivergenceOptions,
): EvaluateRelaxedDivergenceResult {
  const { plan } = opts;
  const sitesCopy: RelaxedChoiceSiteInfo[] = plan.sites.slice();
  let checked = 0;
  let firstUnknownDetail: string | null = null;

  for (let i = 0; i < plan.queries.length; i++) {
    const q = plan.queries[i] as RelaxedDivergenceQuery;
    const res = solveDivQuerySync(q.smt2, opts);
    checked += 1;
    if (res.disagreement) {
      return {
        report: {
          checked: true,
          status: "unknown",
          sites: sitesCopy,
          queries_checked: checked,
          witness: null,
          detail: res.detail ?? `solver disagreement on ${q.name}`,
        },
        disagreement: true,
      };
    }
    if (res.status === "sat") {
      const witness = opts.runQuery === undefined
        ? extractDivergenceWitnessSync(q, res.decisiveSolver, opts.timeoutMs)
        : null;
      return {
        report: {
          checked: true,
          status: "divergent",
          sites: sitesCopy,
          queries_checked: checked,
          witness,
          ...(witness === null ? { detail: `divergence detected on ${q.name}; witness extraction unavailable` } : {}),
        },
        disagreement: false,
      };
    }
    if (res.status !== "unsat" && firstUnknownDetail === null) {
      firstUnknownDetail = res.detail ?? `query ${q.name} returned unknown`;
    }
  }

  if (firstUnknownDetail !== null) {
    return {
      report: {
        checked: true,
        status: "unknown",
        sites: sitesCopy,
        queries_checked: checked,
        witness: null,
        detail: firstUnknownDetail,
      },
      disagreement: false,
    };
  }

  return {
    report: {
      checked: true,
      status: "independent",
      sites: sitesCopy,
      queries_checked: checked,
      witness: null,
    },
    disagreement: false,
  };
}

/**
 * Evaluates a `RelaxedDivergencePlan` asynchronously, reusing a persistent Z3 worker when enabled.
 */
export async function evaluateRelaxedDivergenceAsync(
  opts: EvaluateRelaxedDivergenceOptions,
): Promise<EvaluateRelaxedDivergenceResult> {
  const { plan } = opts;
  const sitesCopy: RelaxedChoiceSiteInfo[] = plan.sites.slice();
  const wantPersistent =
    opts.usePersistentZ3 !== false &&
    opts.startQuery === undefined &&
    (opts.solver === "z3" ||
      opts.secondarySolver === "z3" ||
      (opts.solverMode === "portfolio" && opts.secondarySolver === undefined));
  const pool = wantPersistent ? new PersistentZ3Pool(1) : null;
  const starter: AsyncQueryStarter =
    opts.startQuery !== undefined
      ? opts.startQuery
      : pool !== null
        ? pool.createStarter(startSmt2Async)
        : startSmt2Async;

  try {
    let checked = 0;
    let firstUnknownDetail: string | null = null;

    for (let i = 0; i < plan.queries.length; i++) {
      const q = plan.queries[i] as RelaxedDivergenceQuery;
      const res = await solveDivQueryAsync(q.smt2, opts, starter);
      checked += 1;
      if (res.disagreement) {
        return {
          report: {
            checked: true,
            status: "unknown",
            sites: sitesCopy,
            queries_checked: checked,
            witness: null,
            detail: res.detail ?? `solver disagreement on ${q.name}`,
          },
          disagreement: true,
        };
      }
      if (res.status === "sat") {
        const witness = opts.startQuery === undefined
          ? await extractDivergenceWitnessAsync(q, res.decisiveSolver, opts.timeoutMs)
          : null;
        return {
          report: {
            checked: true,
            status: "divergent",
            sites: sitesCopy,
            queries_checked: checked,
            witness,
            ...(witness === null ? { detail: `divergence detected on ${q.name}; witness extraction unavailable` } : {}),
          },
          disagreement: false,
        };
      }
      if (res.status !== "unsat" && firstUnknownDetail === null) {
        firstUnknownDetail = res.detail ?? `query ${q.name} returned unknown`;
      }
    }

    if (firstUnknownDetail !== null) {
      return {
        report: {
          checked: true,
          status: "unknown",
          sites: sitesCopy,
          queries_checked: checked,
          witness: null,
          detail: firstUnknownDetail,
        },
        disagreement: false,
      };
    }

    return {
      report: {
        checked: true,
        status: "independent",
        sites: sitesCopy,
        queries_checked: checked,
        witness: null,
      },
      disagreement: false,
    };
  } finally {
    if (pool !== null) {
      pool.close();
    }
  }
}

export function formatRelaxedDivergenceMessage(report: RelaxedDivergenceReport): string {
  if (report.status === "independent") {
    return `relaxed-SIMD parameter-independence proved across ${String(report.sites.length)} choice site(s)`;
  }
  if (report.status === "unknown") {
    return report.detail !== undefined && report.detail.length > 0
      ? `relaxed-SIMD divergence check inconclusive: ${report.detail}`
      : "relaxed-SIMD divergence check returned unknown";
  }
  const w = report.witness;
  if (w === null) {
    return report.detail ?? "relaxed-SIMD divergence detected across allowed choice assignments";
  }
  if (w.kind === "branch" && w.branch !== null) {
    return (
      `relaxed-SIMD branch divergence at ${w.branch.mnemonic} offset 0x${w.branch.image_offset.toString(16)} ` +
      `(arm ${String(w.branch.arm_a)} vs arm ${String(w.branch.arm_b)} under two allowed choice assignments)`
    );
  }
  if (w.kind === "return" && w.return_diff !== null) {
    return (
      `relaxed-SIMD return divergence (${w.return_diff.value_a} vs ${w.return_diff.value_b} ` +
      `under two allowed choice assignments)`
    );
  }
  if (w.kind === "memory" && w.memory_diff !== null) {
    return (
      `relaxed-SIMD memory divergence at address ${w.memory_diff.address} ` +
      `(${w.memory_diff.byte_a} vs ${w.memory_diff.byte_b} under two allowed choice assignments)`
    );
  }
  return `relaxed-SIMD ${w.kind} divergence detected under two allowed choice assignments`;
}
