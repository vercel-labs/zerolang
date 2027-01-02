/**
 * Unweakened counterexample extraction for `--experimental=prove`.
 *
 * Soundness invariant:
 *  - Counterexamples are NEVER extracted from weakened quantifier-free reductions
 *    (`qfSmt2` / `qfParts`) or LIA fast-path translations.
 *  - Every counterexample is extracted strictly from either the exact unweakened
 *    original verification condition (`vc.smt2`, `source: "original"`) or a
 *    structurally verified strengthening (`vc.refuteSmt2`, `source: "refute_confirmation"`)
 *    whose every assertion set is a superset of `vc.smt2` so every model satisfies `vc.smt2`.
 */
import { createHash } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";

import { parseSmtScript, sexprKey, type SExpr } from "./reduction-check.ts";
import { upgradeSmtLogicForFp } from "./fp-smt.ts";
import { prepareSmt2ForSolver, resolveSolverExecutable, solverSpawnEnv, type ActiveSolver } from "./solver.ts";

export type ProofCounterexampleSource = "original" | "refute_confirmation";

export type ProofCounterexampleValue = {
  name: string;
  sort: string;
  value: string;
};

export type ProofCounterexample = {
  vc_name: string;
  source: ProofCounterexampleSource;
  unweakened: true;
  query_sha256: string;
  solver: ActiveSolver;
  assignments: ProofCounterexampleValue[];
  truncated: boolean;
};

export type CounterexampleQueryPlan = {
  smt2: string;
  symbolSorts: Map<string, string>;
  truncated: boolean;
};

const DEFAULT_MAX_COUNTEREXAMPLE_SYMBOLS = 128;
const MAX_COUNTEREXAMPLE_TIMEOUT_MS = 5_000;
const MIN_COUNTEREXAMPLE_TIMEOUT_MS = 200;
const COUNTEREXAMPLE_KILL_GRACE_MS = 250;
const MAX_MODEL_OUTPUT_BYTES = 1_048_576;

function sha256Text(text: string): string {
  return "sha256:" + createHash("sha256").update(text).digest("hex");
}

function renderSExpr(node: SExpr): string {
  if (node.kind === "atom") return node.text;
  const parts: string[] = [];
  for (let i = 0; i < node.items.length; i++) {
    parts.push(renderSExpr(node.items[i] as SExpr));
  }
  return "(" + parts.join(" ") + ")";
}

function isScalarSortExpr(node: SExpr): string | null {
  if (node.kind === "atom") {
    if (node.text === "Bool" || node.text === "Int") return node.text;
    return null;
  }
  if (node.items.length === 3) {
    const a = node.items[0] as SExpr;
    const b = node.items[1] as SExpr;
    const c = node.items[2] as SExpr;
    if (
      a.kind === "atom" &&
      a.text === "_" &&
      b.kind === "atom" &&
      b.text === "BitVec" &&
      c.kind === "atom" &&
      /^[0-9]+$/.test(c.text)
    ) {
      return `(_ BitVec ${c.text})`;
    }
  }
  return null;
}

/**
 * Verifies structurally that `candidateSmt2` is a sound strengthening of `originalSmt2`:
 * every non-`check-sat` form in `originalSmt2` appears verbatim in `candidateSmt2`, and any
 * extra forms in `candidateSmt2` are strictly additional `(assert ...)` constraints before a
 * single trailing `(check-sat)`. Thus every model of `candidateSmt2` satisfies `originalSmt2`.
 */
export function isSoundStrengtheningOf(originalSmt2: string, candidateSmt2: string): boolean {
  const origParsed = parseSmtScript(originalSmt2);
  const candParsed = parseSmtScript(candidateSmt2);
  if (!origParsed.ok || !candParsed.ok) return false;
  if (origParsed.forms.length === 0 || candParsed.forms.length < origParsed.forms.length) return false;

  const origLast = origParsed.forms[origParsed.forms.length - 1] as SExpr;
  const candLast = candParsed.forms[candParsed.forms.length - 1] as SExpr;
  if (sexprKey(origLast) !== "(check-sat)" || sexprKey(candLast) !== "(check-sat)") return false;

  const origKeys: string[] = [];
  for (let i = 0; i < origParsed.forms.length - 1; i++) {
    origKeys.push(sexprKey(origParsed.forms[i] as SExpr));
  }

  let origIdx = 0;
  for (let i = 0; i < candParsed.forms.length - 1; i++) {
    const cf = candParsed.forms[i] as SExpr;
    const ck = sexprKey(cf);
    if (origIdx < origKeys.length && ck === origKeys[origIdx]) {
      origIdx += 1;
      continue;
    }
    // Any extra form in the strengthening must strictly be an `(assert ...)` constraint.
    if (cf.kind !== "list" || cf.items.length !== 2) return false;
    const head = cf.items[0] as SExpr;
    if (head.kind !== "atom" || head.text !== "assert") return false;
  }

  return origIdx === origKeys.length;
}

/**
 * Rewrites an unweakened SMT-LIB2 script to enable model production and append a bounded
 * deterministic `(get-value (...))` over its declared scalar constants.
 */
export function buildCounterexampleQuery(
  unweakenedSmt2: string,
  maxSymbols: number = DEFAULT_MAX_COUNTEREXAMPLE_SYMBOLS,
): CounterexampleQueryPlan | null {
  const parsed = parseSmtScript(unweakenedSmt2);
  if (!parsed.ok || parsed.forms.length === 0) return null;

  const last = parsed.forms[parsed.forms.length - 1] as SExpr;
  if (sexprKey(last) !== "(check-sat)") return null;

  const allScalars: { name: string; sort: string }[] = [];
  const seenNames = new Set<string>();
  const outForms: string[] = [];
  let sawProduceModels = false;
  let logicIndex = -1;

  for (let i = 0; i < parsed.forms.length; i++) {
    const form = parsed.forms[i] as SExpr;
    if (form.kind !== "list" || form.items.length === 0) return null;
    const head = form.items[0] as SExpr;
    if (head.kind !== "atom") return null;

    if (head.text === "set-option" && form.items.length === 3) {
      const opt = form.items[1] as SExpr;
      if (opt.kind === "atom" && opt.text === ":produce-models") {
        outForms.push("(set-option :produce-models true)");
        sawProduceModels = true;
        continue;
      }
    }
    if (head.text === "set-logic") {
      logicIndex = outForms.length;
    }

    if (head.text === "declare-const" && form.items.length === 3) {
      const nameExpr = form.items[1] as SExpr;
      const sortExpr = form.items[2] as SExpr;
      if (nameExpr.kind === "atom" && !seenNames.has(nameExpr.text)) {
        const sort = isScalarSortExpr(sortExpr);
        if (sort !== null) {
          seenNames.add(nameExpr.text);
          allScalars.push({ name: nameExpr.text, sort });
        }
      }
    } else if (head.text === "declare-fun" && form.items.length === 4) {
      const nameExpr = form.items[1] as SExpr;
      const argsExpr = form.items[2] as SExpr;
      const sortExpr = form.items[3] as SExpr;
      if (
        nameExpr.kind === "atom" &&
        argsExpr.kind === "list" &&
        argsExpr.items.length === 0 &&
        !seenNames.has(nameExpr.text)
      ) {
        const sort = isScalarSortExpr(sortExpr);
        if (sort !== null) {
          seenNames.add(nameExpr.text);
          allScalars.push({ name: nameExpr.text, sort });
        }
      }
    }

    outForms.push(renderSExpr(form));
  }

  if (!sawProduceModels) {
    const insertAt = logicIndex >= 0 ? logicIndex + 1 : 0;
    outForms.splice(insertAt, 0, "(set-option :produce-models true)");
  }

  allScalars.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const limit = maxSymbols > 0 ? maxSymbols : DEFAULT_MAX_COUNTEREXAMPLE_SYMBOLS;
  const truncated = allScalars.length > limit;
  const selected = truncated ? allScalars.slice(0, limit) : allScalars;

  const symbolSorts = new Map<string, string>();
  const names: string[] = [];
  for (let i = 0; i < selected.length; i++) {
    const s = selected[i] as { name: string; sort: string };
    symbolSorts.set(s.name, s.sort);
    names.push(s.name);
  }

  if (names.length > 0) {
    outForms.push("(get-value (" + names.join(" ") + "))");
  }
  return {
    smt2: upgradeSmtLogicForFp(outForms.join("\n") + "\n"),
    symbolSorts,
    truncated,
  };
}

function binaryBitsToHex(bits: string): string {
  const hexChars = "0123456789abcdef";
  let out = "#x";
  for (let i = 0; i < bits.length; i += 4) {
    const n =
      ((bits.charCodeAt(i) - 48) << 3) |
      ((bits.charCodeAt(i + 1) - 48) << 2) |
      ((bits.charCodeAt(i + 2) - 48) << 1) |
      (bits.charCodeAt(i + 3) - 48);
    out += hexChars.charAt(n);
  }
  return out;
}

export function normalizeSmtLiteral(expr: SExpr): string {
  if (expr.kind === "atom") {
    const t = expr.text;
    if (t.startsWith("#x") || t.startsWith("#X")) {
      return "#x" + t.slice(2).toLowerCase();
    }
    if (t.startsWith("#b")) {
      const bits = t.slice(2);
      if (bits.length > 0 && bits.length % 4 === 0 && /^[01]+$/.test(bits)) {
        return binaryBitsToHex(bits);
      }
      return t;
    }
    return t;
  }
  if (expr.items.length === 2) {
    const op = expr.items[0] as SExpr;
    const arg = expr.items[1] as SExpr;
    if (op.kind === "atom" && op.text === "-" && arg.kind === "atom" && /^[0-9]+$/.test(arg.text)) {
      return "-" + arg.text;
    }
  }
  return renderSExpr(expr);
}

/**
 * Strictly parses solver stdout from a `(check-sat)` + `(get-value (...))` counterexample run.
 * Fails closed unless the first non-empty line is `"sat"` and the remainder is one valid
 * `(get-value ...)` association list (or empty when no scalar symbols were requested).
 */
export function parseGetValueOutput(
  stdout: string,
  symbolSorts: ReadonlyMap<string, string>,
): ProofCounterexampleValue[] | null {
  const lines = stdout.split(/\r?\n/);
  let firstIdx = -1;
  for (let i = 0; i < lines.length; i++) {
    if ((lines[i] as string).trim().length > 0) {
      firstIdx = i;
      break;
    }
  }
  if (firstIdx < 0) return null;
  if ((lines[firstIdx] as string).trim() !== "sat") return null;

  const rest = lines.slice(firstIdx + 1).join("\n").trim();
  if (symbolSorts.size === 0) {
    return rest.length === 0 ? [] : null;
  }
  if (rest.length === 0) return null;

  const parsed = parseSmtScript(rest);
  if (!parsed.ok || parsed.forms.length !== 1) return null;
  const top = parsed.forms[0] as SExpr;
  if (top.kind !== "list") return null;

  const out: ProofCounterexampleValue[] = [];
  for (let i = 0; i < top.items.length; i++) {
    const pair = top.items[i] as SExpr;
    if (pair.kind !== "list" || pair.items.length !== 2) return null;
    const sym = pair.items[0] as SExpr;
    const val = pair.items[1] as SExpr;
    if (sym.kind !== "atom") return null;
    const sort = symbolSorts.get(sym.text);
    if (sort === undefined) return null;
    out.push({
      name: sym.text,
      sort,
      value: normalizeSmtLiteral(val),
    });
  }
  out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return out;
}

function modelSolverArgv(solver: ActiveSolver, budgetMs: number, hasQuant: boolean): string[] {
  if (solver === "z3") {
    return ["-in", "-smt2", "-t:" + String(budgetMs)];
  }
  if (solver === "bitwuzla") {
    return ["--lang", "smt2", "--bv-output-format", "16", "--time-limit", String(budgetMs)];
  }
  return hasQuant
    ? ["--lang", "smt2", "--tlimit-per=" + String(budgetMs), "--seed=0", "--mbqi"]
    : ["--lang", "smt2", "--tlimit-per=" + String(budgetMs), "--seed=0"];
}

function clampModelBudgetMs(remainingMs: number): number {
  if (!Number.isFinite(remainingMs) || remainingMs <= 0) return MIN_COUNTEREXAMPLE_TIMEOUT_MS;
  const rounded = Math.floor(remainingMs);
  if (rounded < MIN_COUNTEREXAMPLE_TIMEOUT_MS) return MIN_COUNTEREXAMPLE_TIMEOUT_MS;
  if (rounded > MAX_COUNTEREXAMPLE_TIMEOUT_MS) return MAX_COUNTEREXAMPLE_TIMEOUT_MS;
  return rounded;
}

export type ExtractCounterexampleOptions = {
  vcName: string;
  solver: ActiveSolver;
  originalSmt2: string;
  candidateSmt2: string;
  source: ProofCounterexampleSource;
  remainingMs: number;
};

function selectUnweakenedTarget(opts: ExtractCounterexampleOptions): {
  smt2: string;
  source: ProofCounterexampleSource;
} {
  if (opts.source === "refute_confirmation" && isSoundStrengtheningOf(opts.originalSmt2, opts.candidateSmt2)) {
    return { smt2: opts.candidateSmt2, source: "refute_confirmation" };
  }
  return { smt2: opts.originalSmt2, source: "original" };
}

/**
 * Synchronously extracts a concrete counterexample strictly from the unweakened condition.
 * Returns `null` if model extraction times out, fails, or the unweakened query is not `sat`.
 */
export function extractUnweakenedCounterexample(opts: ExtractCounterexampleOptions): ProofCounterexample | null {
  const chosen = selectUnweakenedTarget(opts);
  const plan = buildCounterexampleQuery(chosen.smt2);
  if (plan === null) return null;

  const exe = resolveSolverExecutable(opts.solver);
  if (exe === null) return null;
  const budgetMs = clampModelBudgetMs(opts.remainingMs);
  const effectiveSmt2 = prepareSmt2ForSolver(opts.solver, plan.smt2);
  const hasQuant = effectiveSmt2.indexOf("(forall ") >= 0 || effectiveSmt2.indexOf("(exists ") >= 0;
  const args = modelSolverArgv(opts.solver, budgetMs, hasQuant);
  const res = spawnSync(exe, args, {
    cwd: tmpdir(),
    env: solverSpawnEnv(),
    input: effectiveSmt2,
    encoding: "utf8",
    timeout: budgetMs + COUNTEREXAMPLE_KILL_GRACE_MS,
    maxBuffer: MAX_MODEL_OUTPUT_BYTES,
    windowsHide: true,
  });
  if (res.error !== undefined || res.status !== 0) return null;
  if ((res.stderr ?? "").trim().length > 0) return null;
  const assignments = parseGetValueOutput(res.stdout ?? "", plan.symbolSorts);
  if (assignments === null) return null;

  return {
    vc_name: opts.vcName,
    source: chosen.source,
    unweakened: true,
    query_sha256: sha256Text(chosen.smt2),
    solver: opts.solver,
    assignments,
    truncated: plan.truncated,
  };
}

/**
 * Asynchronously extracts a concrete counterexample strictly from the unweakened condition.
 * Returns `null` if model extraction times out, fails, or the unweakened query is not `sat`.
 */
export async function extractUnweakenedCounterexampleAsync(
  opts: ExtractCounterexampleOptions,
): Promise<ProofCounterexample | null> {
  const chosen = selectUnweakenedTarget(opts);
  const plan = buildCounterexampleQuery(chosen.smt2);
  if (plan === null) return null;

  const exe = resolveSolverExecutable(opts.solver);
  if (exe === null) return null;
  const budgetMs = clampModelBudgetMs(opts.remainingMs);
  const effectiveSmt2 = prepareSmt2ForSolver(opts.solver, plan.smt2);
  const hasQuant = effectiveSmt2.indexOf("(forall ") >= 0 || effectiveSmt2.indexOf("(exists ") >= 0;
  const args = modelSolverArgv(opts.solver, budgetMs, hasQuant);
  const child = spawn(exe, args, {
    cwd: tmpdir(),
    env: solverSpawnEnv(),
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  });

  return new Promise<ProofCounterexample | null>((resolve) => {
    let settled = false;
    let stdout = "";
    let stderr = "";
    let outBytes = 0;
    let overflowed = false;
    let timedOut = false;

    const finish = (val: ProofCounterexample | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    };

    const timer = setTimeout(() => {
      if (!settled) {
        timedOut = true;
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
      }
    }, budgetMs + COUNTEREXAMPLE_KILL_GRACE_MS);

    if (child.stdout !== null) {
      child.stdout.on("data", (chunk: Buffer) => {
        outBytes += chunk.length;
        if (outBytes > MAX_MODEL_OUTPUT_BYTES) {
          overflowed = true;
          try {
            child.kill("SIGKILL");
          } catch {
            // ignore
          }
          return;
        }
        stdout += chunk.toString("utf8");
      });
    }
    if (child.stderr !== null) {
      child.stderr.on("data", (chunk: Buffer) => {
        outBytes += chunk.length;
        if (outBytes > MAX_MODEL_OUTPUT_BYTES) {
          overflowed = true;
          try {
            child.kill("SIGKILL");
          } catch {
            // ignore
          }
          return;
        }
        stderr += chunk.toString("utf8");
      });
    }
    if (child.stdin !== null) {
      child.stdin.on("error", () => {
        // ignore EPIPE
      });
      child.stdin.end(effectiveSmt2);
    }

    child.on("error", () => finish(null));
    child.on("close", (code: number | null) => {
      if (timedOut || overflowed || code !== 0 || stderr.trim().length > 0) {
        finish(null);
        return;
      }
      const assignments = parseGetValueOutput(stdout, plan.symbolSorts);
      if (assignments === null) {
        finish(null);
        return;
      }
      finish({
        vc_name: opts.vcName,
        source: chosen.source,
        unweakened: true,
        query_sha256: sha256Text(chosen.smt2),
        solver: opts.solver,
        assignments,
        truncated: plan.truncated,
      });
    });
  });
}
