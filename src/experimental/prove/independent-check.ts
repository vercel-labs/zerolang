/**
 * Step 10 independent proof-check helpers for `--experimental=prove`:
 *   1. `cvc5` Alethe proof generation + `carcara` independent checking (`runCvc5CarcaraCheck`,
 *      `inspectAletheProof`), failing closed on any `hole`, `trust`, `holey`, or `invalid` verdict.
 *   2. Deterministic SMT-LIB2 -> Lean 4 `Std.Tactic.BVDecide` translation and checking
 *      (`emitLeanBvDecideModule`, `runLeanBvDecideCheck`), supporting pure `QF_BV` VCs directly
 *      and `checkVcReduction`-verified quantifier-free UF/Array reductions via Lean-kernel-proved
 *      `subst` and `congrArg` Ackermann congruence lemmas.
 *
 * Uses zero `BigInt`, no shell execution, and erasable TypeScript so Node 24 and
 * `scriptc --strict` share identical behavior.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { removeDirRecursiveWithRetry } from "../../fs-cleanup.ts";
import { parseSmtScript, type SExpr } from "./reduction-check.ts";

export type VcFragmentKind = "pure-qfbv" | "qf-uf-array" | "quantified";

export type AletheGranularity = "theory-rewrite" | "dsl-rewrite";

export type AletheProofAudit = {
  stepCount: number;
  holeCount: number;
  trustCount: number;
  bvBitblastStepCount: number;
  rareRewriteCount: number;
  citedRareRules: string[];
  uniqueRules: string[];
};

export type Cvc5CarcaraOptions = {
  granularity?: AletheGranularity;
  rareFile?: string | null;
  timeoutMs?: number;
};

export type Cvc5CarcaraResult = {
  ok: boolean;
  holeFree: boolean;
  cvc5Status: "unsat" | "sat" | "unknown" | "timeout" | "unavailable" | "error";
  carcaraVerdict: "valid" | "holey" | "invalid" | "unavailable" | "not_run" | "error";
  solveMs: number;
  checkMs: number;
  proofBytes: number;
  audit: AletheProofAudit | null;
  detail: string;
};

export type LeanEmitMode = "bare" | "ackermann";

export type LeanBvDecideEmitResult =
  | {
      ok: true;
      theoremName: string;
      fragment: VcFragmentKind;
      assertionCount: number;
      ackermannLemmas: number;
      leanSource: string;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

export type LeanBvDecideCheckOptions = {
  mode?: LeanEmitMode;
  timeoutMs?: number;
};

export type LeanBvDecideCheckResult = {
  ok: boolean;
  status: "proved" | "failed" | "unsupported" | "timeout" | "unavailable" | "error";
  fragment: VcFragmentKind | null;
  ms: number;
  axioms: string[];
  hasSorry: boolean;
  detail: string;
};

type SortInfo =
  | { kind: "bool" }
  | { kind: "bv"; width: number }
  | { kind: "arr"; dom: number; cod: number };

const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 60_000;

function clampTimeout(ms: number | undefined): number {
  if (ms === undefined || !Number.isFinite(ms)) return 15_000;
  const n = Math.floor(ms);
  if (n < MIN_TIMEOUT_MS) return MIN_TIMEOUT_MS;
  if (n > MAX_TIMEOUT_MS) return MAX_TIMEOUT_MS;
  return n;
}

const LEAN_RESERVED_THEOREM_NAMES = new Set<string>([
  "True",
  "False",
  "Bool",
  "BitVec",
  "Prop",
  "Type",
  "Sort",
  "true",
  "false",
  "theorem",
  "def",
  "lemma",
  "by",
  "fun",
  "let",
  "in",
  "if",
  "then",
  "else",
  "match",
  "with",
  "where",
  "import",
  "namespace",
  "end",
  "forall",
  "exists",
  "have",
  "show",
  "do",
  "sorry",
  "congrArg",
  "eq_self",
  "true_and",
]);

function isSafeLeanIdent(name: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(name);
}

function isSafeLeanTheoremName(name: string): boolean {
  return isSafeLeanIdent(name) && !LEAN_RESERVED_THEOREM_NAMES.has(name);
}

function isValidSmtSymbolName(name: string): boolean {
  if (name.length === 0 || name === "true" || name === "false" || name.startsWith("#")) {
    return false;
  }
  return !/[\s()";]/.test(name);
}

function sanitizeSmtHint(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length && out.length < 32; i++) {
    const ch = raw.charAt(i);
    if ((ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9")) {
      out += ch;
    } else {
      out += "_";
    }
  }
  return out.length > 0 ? out : "sym";
}

/**
 * Inspects an Alethe proof text without external dependencies, counting total steps,
 * `:rule hole` / `:rule trust` steps, `bv_bitblast_step_*` steps, and cited RARE rules.
 */
export function inspectAletheProof(proofText: string): AletheProofAudit {
  let stepCount = 0;
  let holeCount = 0;
  let trustCount = 0;
  let bvBitblastStepCount = 0;
  let rareRewriteCount = 0;
  const uniqueRulesSet = new Set<string>();
  const citedRareSet = new Set<string>();

  const stepRe = /\(step\s+\S+/g;
  while (stepRe.exec(proofText) !== null) {
    stepCount += 1;
  }

  const ruleRe = /:rule\s+([^\s)]+)/g;
  let m: RegExpExecArray | null = ruleRe.exec(proofText);
  while (m !== null) {
    const rule = m[1] as string;
    uniqueRulesSet.add(rule);
    if (rule === "hole") holeCount += 1;
    else if (rule === "trust") trustCount += 1;
    else if (rule.startsWith("bv_bitblast_step_")) bvBitblastStepCount += 1;
    else if (rule === "rare_rewrite") rareRewriteCount += 1;
    m = ruleRe.exec(proofText);
  }

  const rareRe = /:rule\s+rare_rewrite[\s\S]{0,64}?"([A-Za-z0-9_-]+)"/g;
  let rm: RegExpExecArray | null = rareRe.exec(proofText);
  while (rm !== null) {
    citedRareSet.add(rm[1] as string);
    rm = rareRe.exec(proofText);
  }

  return {
    stepCount,
    holeCount,
    trustCount,
    bvBitblastStepCount,
    rareRewriteCount,
    citedRareRules: Array.from(citedRareSet).sort(),
    uniqueRules: Array.from(uniqueRulesSet).sort(),
  };
}

/**
 * Evaluates a Carcara stdout/stderr + exit status together with the Alethe proof audit.
 * Fails closed on any `holey` or `invalid` verdict, any non-zero exit code, or any
 * `:rule hole` / `:rule trust` step in the proof.
 */
export function evaluateCarcaraOutput(
  exitStatus: number | null,
  stdout: string,
  stderr: string,
  audit: AletheProofAudit,
): { ok: boolean; holeFree: boolean; verdict: "valid" | "holey" | "invalid" | "error"; detail: string } {
  const lines = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const lastLine = lines.length > 0 ? (lines[lines.length - 1] as string) : "";
  const errLine =
    stderr
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.includes("error:") || l.includes("note:")) ?? "";

  if (lastLine === "valid" && exitStatus === 0) {
    if (audit.holeCount > 0 || audit.trustCount > 0) {
      return {
        ok: false,
        holeFree: false,
        verdict: "holey",
        detail: `proof contains ${String(audit.holeCount)} hole(s) and ${String(audit.trustCount)} trust step(s)`,
      };
    }
    return { ok: true, holeFree: true, verdict: "valid", detail: "valid (0 holes)" };
  }
  if (lastLine === "holey") {
    return {
      ok: false,
      holeFree: false,
      verdict: "holey",
      detail: `carcara reported holey (${String(audit.holeCount)} hole(s), ${String(audit.trustCount)} trust step(s))`,
    };
  }
  if (lastLine === "invalid" || exitStatus !== 0) {
    return {
      ok: false,
      holeFree: false,
      verdict: "invalid",
      detail: errLine.length > 0 ? errLine : `carcara exited with status ${String(exitStatus)}`,
    };
  }
  return {
    ok: false,
    holeFree: false,
    verdict: "error",
    detail: errLine.length > 0 ? errLine : "unexpected carcara output",
  };
}

/**
 * Checks whether `cvc5` and `carcara` are available on PATH and prints their version lines.
 */
export function probeCvc5AndCarcara(): {
  cvc5: string | null;
  carcara: string | null;
} {
  const c = spawnSync("cvc5", ["--version"], { encoding: "utf8", timeout: 5000 });
  const k = spawnSync("carcara", ["--version"], { encoding: "utf8", timeout: 5000 });
  const cvc5Ver = !c.error && c.status === 0 ? ((c.stdout ?? "").trim().split(/\r?\n/)[0] ?? null) : null;
  const carcaraVer = !k.error && k.status === 0 ? ((k.stdout ?? "").trim().split(/\r?\n/)[0] ?? null) : null;
  return { cvc5: cvc5Ver, carcara: carcaraVer };
}

/**
 * Runs `cvc5` to generate an Alethe proof and verifies it independently with `carcara`.
 * Accepts ONLY hole-free (`valid`, 0 holes, 0 trust steps) proofs.
 */
export function runCvc5CarcaraCheck(smt2: string, options: Cvc5CarcaraOptions = {}): Cvc5CarcaraResult {
  const granularity: AletheGranularity = options.granularity ?? "theory-rewrite";
  const timeoutMs = clampTimeout(options.timeoutMs);
  const problem = smt2.includes("(set-logic ") ? smt2 : "(set-logic ALL)\n" + smt2;

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-cvc5-carcara-"));
  try {
    const smtPath = join(tmpDir, "vc.smt2");
    const prfPath = join(tmpDir, "vc.alethe");
    writeFileSync(smtPath, problem, "utf8");

    const t0 = Date.now();
    const cvc = spawnSync(
      "cvc5",
      [
        `--tlimit=${String(timeoutMs)}`,
        "--dump-proofs",
        "--proof-format-mode=alethe",
        "--proof-alethe-res-pivots",
        `--proof-granularity=${granularity}`,
        smtPath,
      ],
      { encoding: "utf8", timeout: timeoutMs + 2000, maxBuffer: 64 * 1024 * 1024 },
    );
    const solveMs = Date.now() - t0;

    if (cvc.error !== undefined) {
      const msg = String(cvc.error.message ?? cvc.error);
      if (msg.includes("ENOENT")) {
        return {
          ok: false,
          holeFree: false,
          cvc5Status: "unavailable",
          carcaraVerdict: "not_run",
          solveMs,
          checkMs: 0,
          proofBytes: 0,
          audit: null,
          detail: "cvc5 is not installed on PATH",
        };
      }
      if (msg.includes("ETIMEDOUT")) {
        return {
          ok: false,
          holeFree: false,
          cvc5Status: "timeout",
          carcaraVerdict: "not_run",
          solveMs,
          checkMs: 0,
          proofBytes: 0,
          audit: null,
          detail: `cvc5 timed out after ${String(timeoutMs)} ms`,
        };
      }
      return {
        ok: false,
        holeFree: false,
        cvc5Status: "error",
        carcaraVerdict: "not_run",
        solveMs,
        checkMs: 0,
        proofBytes: 0,
        audit: null,
        detail: msg,
      };
    }

    const out = cvc.stdout ?? "";
    const stderr = cvc.stderr ?? "";
    const nl = out.indexOf("\n");
    const firstLine = (nl >= 0 ? out.slice(0, nl) : out).trim();

    if (firstLine !== "unsat") {
      const isTimeout = stderr.includes("timeout") || cvc.signal !== null;
      const st: Cvc5CarcaraResult["cvc5Status"] =
        firstLine === "sat"
          ? "sat"
          : firstLine === "unknown"
            ? "unknown"
            : isTimeout
              ? "timeout"
              : "error";
      return {
        ok: false,
        holeFree: false,
        cvc5Status: st,
        carcaraVerdict: "not_run",
        solveMs,
        checkMs: 0,
        proofBytes: 0,
        audit: null,
        detail: firstLine.length > 0 ? firstLine : (stderr.trim().split(/\r?\n/)[0] ?? `cvc5 exit ${String(cvc.status)}`),
      };
    }

    const proofText = nl >= 0 ? out.slice(nl + 1) : "";
    const audit = inspectAletheProof(proofText);
    writeFileSync(prfPath, proofText, "utf8");

    const carcaraArgs: string[] = ["check"];
    if (options.rareFile !== undefined && options.rareFile !== null && options.rareFile.length > 0) {
      carcaraArgs.push("--rare-file", options.rareFile);
    }
    carcaraArgs.push(prfPath, smtPath);

    const t1 = Date.now();
    const car = spawnSync("carcara", carcaraArgs, {
      encoding: "utf8",
      timeout: timeoutMs + 2000,
      maxBuffer: 16 * 1024 * 1024,
    });
    const checkMs = Date.now() - t1;

    if (car.error !== undefined) {
      const msg = String(car.error.message ?? car.error);
      return {
        ok: false,
        holeFree: false,
        cvc5Status: "unsat",
        carcaraVerdict: msg.includes("ENOENT") ? "unavailable" : "error",
        solveMs,
        checkMs,
        proofBytes: proofText.length,
        audit,
        detail: msg.includes("ENOENT") ? "carcara is not installed on PATH" : msg,
      };
    }

    const evaluated = evaluateCarcaraOutput(car.status, car.stdout ?? "", car.stderr ?? "", audit);
    return {
      ok: evaluated.ok,
      holeFree: evaluated.holeFree,
      cvc5Status: "unsat",
      carcaraVerdict: evaluated.verdict,
      solveMs,
      checkMs,
      proofBytes: proofText.length,
      audit,
      detail: evaluated.detail,
    };
  } finally {
    removeDirRecursiveWithRetry(tmpDir);
  }
}

// ---------------------------------------------------------------------------
// Deterministic SMT-LIB2 -> Lean 4 Std.Tactic.BVDecide translator
// ---------------------------------------------------------------------------

function parseSmtSort(e: SExpr): SortInfo | null {
  if (e.kind === "atom" && e.text === "Bool") return { kind: "bool" };
  if (
    e.kind === "list" &&
    e.items.length === 3 &&
    e.items[0]!.kind === "atom" &&
    e.items[0]!.text === "_" &&
    e.items[1]!.kind === "atom" &&
    e.items[1]!.text === "BitVec" &&
    e.items[2]!.kind === "atom" &&
    /^[0-9]+$/.test(e.items[2]!.text)
  ) {
    const w = Number(e.items[2]!.text);
    if (w > 0 && w <= 4096) return { kind: "bv", width: w };
  }
  if (e.kind === "list" && e.items.length === 3 && e.items[0]!.kind === "atom" && e.items[0]!.text === "Array") {
    const dom = parseSmtSort(e.items[1]!);
    const cod = parseSmtSort(e.items[2]!);
    if (dom !== null && dom.kind === "bv" && cod !== null && cod.kind === "bv") {
      return { kind: "arr", dom: dom.width, cod: cod.width };
    }
  }
  return null;
}

function leanTypeOfSort(s: SortInfo): string {
  if (s.kind === "bool") return "_root_.Bool";
  if (s.kind === "bv") return `_root_.BitVec ${String(s.width)}`;
  return `(_root_.BitVec ${String(s.dom)} → _root_.BitVec ${String(s.cod)})`;
}

function isSimpleBitVecOrBoolCmp(op: string): boolean {
  return (
    op === "=" ||
    op === "not" ||
    op === "and" ||
    op === "or" ||
    op === "=>" ||
    op === "xor" ||
    op === "bvult" ||
    op === "bvule" ||
    op === "bvugt" ||
    op === "bvuge" ||
    op === "bvslt" ||
    op === "bvsle" ||
    op === "bvsgt" ||
    op === "bvsge" ||
    op === "forall" ||
    op === "exists"
  );
}

/**
 * Translates an SMT-LIB2 verification condition into a Lean 4 theorem proving `False`
 * from all asserted hypotheses via `Std.Tactic.BVDecide` (`bv_decide`).
 *
 * Fails closed on malformed SMT-LIB2, missing assertions, or unsupported sorts/operators.
 * Never drops an assertion or weakens a goal.
 */
export function emitLeanBvDecideModule(
  theoremName: string,
  smt2: string,
  mode: LeanEmitMode = "bare",
): LeanBvDecideEmitResult {
  if (!isSafeLeanTheoremName(theoremName)) {
    return { ok: false, code: "lean-bad-theorem-name", message: `invalid Lean theorem name '${theoremName}'` };
  }

  const parsed = parseSmtScript(smt2);
  if (parsed.ok === false) {
    return { ok: false, code: "lean-smt-parse", message: parsed.message };
  }

  const allocatedLeanNames = new Set<string>([theoremName]);
  let constCounter = 0;
  let funCounter = 0;
  let quantCounter = 0;

  function allocLeanName(kind: "c" | "f" | "q", smtName: string): string {
    const hint = sanitizeSmtHint(smtName);
    let idx = kind === "c" ? constCounter++ : kind === "f" ? funCounter++ : quantCounter++;
    let cand = `smt_${kind}_${String(idx)}_${hint}`;
    while (allocatedLeanNames.has(cand)) {
      idx = kind === "c" ? constCounter++ : kind === "f" ? funCounter++ : quantCounter++;
      cand = `smt_${kind}_${String(idx)}_${hint}`;
    }
    allocatedLeanNames.add(cand);
    return cand;
  }

  const constDecls: { name: string; leanName: string; sort: SortInfo }[] = [];
  const funDecls: { name: string; leanName: string; params: SortInfo[]; ret: SortInfo }[] = [];
  const env = new Map<string, SortInfo>();
  const constLeanNames = new Map<string, string>();
  const funEnv = new Map<string, { params: SortInfo[]; ret: SortInfo }>();
  const funLeanNames = new Map<string, string>();
  const asserts: SExpr[] = [];

  for (let i = 0; i < parsed.forms.length; i++) {
    const cmd = parsed.forms[i]!;
    if (cmd.kind !== "list" || cmd.items.length === 0) continue;
    const head = cmd.items[0]!;
    if (head.kind !== "atom") continue;

    if (head.text === "set-option" || head.text === "set-logic" || head.text === "check-sat" || head.text === "exit") {
      continue;
    }
    if (head.text === "declare-const" && cmd.items.length === 3 && cmd.items[1]!.kind === "atom") {
      const name = cmd.items[1]!.text;
      if (!isValidSmtSymbolName(name)) {
        return { ok: false, code: "lean-bad-ident", message: `unsupported SMT identifier '${name}'` };
      }
      if (env.has(name) || funEnv.has(name)) {
        return { ok: false, code: "lean-duplicate-decl", message: `duplicate SMT declaration '${name}'` };
      }
      const sort = parseSmtSort(cmd.items[2]!);
      if (sort === null) {
        return { ok: false, code: "lean-unsupported-sort", message: `unsupported sort on '${name}'` };
      }
      const leanName = allocLeanName("c", name);
      constDecls.push({ name, leanName, sort });
      env.set(name, sort);
      constLeanNames.set(name, leanName);
      continue;
    }
    if (head.text === "declare-fun" && cmd.items.length === 4 && cmd.items[1]!.kind === "atom" && cmd.items[2]!.kind === "list") {
      const name = cmd.items[1]!.text;
      if (!isValidSmtSymbolName(name)) {
        return { ok: false, code: "lean-bad-ident", message: `unsupported SMT identifier '${name}'` };
      }
      if (env.has(name) || funEnv.has(name)) {
        return { ok: false, code: "lean-duplicate-decl", message: `duplicate SMT declaration '${name}'` };
      }
      const params: SortInfo[] = [];
      for (let j = 0; j < cmd.items[2]!.items.length; j++) {
        const ps = parseSmtSort(cmd.items[2]!.items[j]!);
        if (ps === null) {
          return { ok: false, code: "lean-unsupported-sort", message: `unsupported parameter sort on '${name}'` };
        }
        params.push(ps);
      }
      const ret = parseSmtSort(cmd.items[3]!);
      if (ret === null) {
        return { ok: false, code: "lean-unsupported-sort", message: `unsupported return sort on '${name}'` };
      }
      if (params.length === 0) {
        const leanName = allocLeanName("c", name);
        constDecls.push({ name, leanName, sort: ret });
        env.set(name, ret);
        constLeanNames.set(name, leanName);
      } else {
        const leanName = allocLeanName("f", name);
        funDecls.push({ name, leanName, params, ret });
        funEnv.set(name, { params, ret });
        funLeanNames.set(name, leanName);
      }
      continue;
    }
    if (head.text === "assert" && cmd.items.length === 2) {
      asserts.push(cmd.items[1]!);
      continue;
    }
    return {
      ok: false,
      code: "lean-unsupported-command",
      message: `unsupported SMT command '${head.text}'`,
    };
  }

  if (asserts.length === 0) {
    return { ok: false, code: "lean-empty-assertions", message: "SMT script contains no assertions" };
  }

  let hasQuant = false;
  let hasUfOrArr = false;
  const usedConsts = new Set<string>();
  const usedFuns = new Set<string>();
  const appsByFn = new Map<string, Set<string>>();
  // Detect top-level array equality hypotheses `a = b` inside assertions (for kernel-checked `subst`).
  const topArrayEqs: { hypIdx: number; lhs: string; rhs: string; isConjunct: boolean }[] = [];

  function inferSort(e: SExpr, locals: ReadonlyMap<string, SortInfo>): SortInfo | null {
    if (e.kind === "atom") {
      if (e.text === "true" || e.text === "false") return { kind: "bool" };
      if (/^#x[0-9a-fA-F]+$/.test(e.text)) return { kind: "bv", width: (e.text.length - 2) * 4 };
      if (/^#b[01]+$/.test(e.text)) return { kind: "bv", width: e.text.length - 2 };
      return locals.get(e.text) ?? env.get(e.text) ?? null;
    }
    if (e.items.length === 0) return null;
    const h = e.items[0]!;
    if (h.kind === "list" && h.items.length >= 3 && h.items[0]!.kind === "atom" && h.items[0]!.text === "_") {
      const op = h.items[1]!.kind === "atom" ? h.items[1]!.text : "";
      if (op === "extract" && h.items.length === 4 && h.items[2]!.kind === "atom" && h.items[3]!.kind === "atom") {
        return { kind: "bv", width: Number(h.items[2]!.text) - Number(h.items[3]!.text) + 1 };
      }
      if ((op === "zero_extend" || op === "sign_extend") && h.items[2]!.kind === "atom" && e.items.length === 2) {
        const inner = inferSort(e.items[1]!, locals);
        if (inner !== null && inner.kind === "bv") {
          return { kind: "bv", width: inner.width + Number(h.items[2]!.text) };
        }
      }
    }
    if (h.kind !== "atom") return null;
    const op = h.text;
    if (isSimpleBitVecOrBoolCmp(op)) return { kind: "bool" };
    if (op === "ite" && e.items.length === 4) return inferSort(e.items[2]!, locals);
    if (op === "let" && e.items.length === 3 && e.items[1]!.kind === "list") {
      const nextLocals = new Map(locals);
      for (let j = 0; j < e.items[1]!.items.length; j++) {
        const b = e.items[1]!.items[j]!;
        if (b.kind === "list" && b.items.length === 2 && b.items[0]!.kind === "atom") {
          const bs = inferSort(b.items[1]!, locals);
          if (bs !== null) nextLocals.set(b.items[0]!.text, bs);
        }
      }
      return inferSort(e.items[2]!, nextLocals);
    }
    if (op === "concat" && e.items.length === 3) {
      const a = inferSort(e.items[1]!, locals);
      const b = inferSort(e.items[2]!, locals);
      if (a !== null && a.kind === "bv" && b !== null && b.kind === "bv") {
        return { kind: "bv", width: a.width + b.width };
      }
    }
    if (op === "select" && e.items.length === 3) {
      const arr = inferSort(e.items[1]!, locals);
      if (arr !== null && arr.kind === "arr") return { kind: "bv", width: arr.cod };
    }
    const fnInfo = funEnv.get(op);
    if (fnInfo !== undefined) return fnInfo.ret;
    if (op.startsWith("bv") && e.items.length >= 2) return inferSort(e.items[1]!, locals);
    return null;
  }

  function recordGroundApp(fnName: string, argLean: string): void {
    let set = appsByFn.get(fnName);
    if (set === undefined) {
      set = new Set<string>();
      appsByFn.set(fnName, set);
    }
    set.add(argLean);
  }

  let translateError: string | null = null;

  function toLean(
    e: SExpr,
    locals: ReadonlyMap<string, SortInfo>,
    asProp: boolean,
    subst: ReadonlyMap<string, string>,
    quantDepth: number,
  ): string {
    if (translateError !== null) return "_root_.False";
    if (e.kind === "atom") {
      if (e.text === "true") return asProp ? "_root_.True" : "_root_.Bool.true";
      if (e.text === "false") return asProp ? "_root_.False" : "_root_.Bool.false";
      if (/^#x[0-9a-fA-F]+$/.test(e.text)) {
        const w = (e.text.length - 2) * 4;
        return `(0x${e.text.slice(2)}#${String(w)})`;
      }
      if (/^#b[01]+$/.test(e.text)) {
        const w = e.text.length - 2;
        return `(0b${e.text.slice(2)}#${String(w)})`;
      }
      const mapped = subst.get(e.text);
      if (mapped !== undefined) {
        return asProp ? `(${mapped} = _root_.Bool.true)` : mapped;
      }
      const constLean = constLeanNames.get(e.text);
      if (constLean !== undefined) {
        usedConsts.add(e.text);
        return asProp ? `(${constLean} = _root_.Bool.true)` : constLean;
      }
      translateError = `undeclared SMT symbol '${e.text}'`;
      return "_root_.False";
    }

    if (e.items.length === 0) {
      translateError = "empty S-expression";
      return "_root_.False";
    }
    const h = e.items[0]!;
    if (h.kind === "list" && h.items.length >= 3 && h.items[0]!.kind === "atom" && h.items[0]!.text === "_") {
      const op = h.items[1]!.kind === "atom" ? h.items[1]!.text : "";
      if (op === "extract" && h.items.length === 4 && h.items[2]!.kind === "atom" && h.items[3]!.kind === "atom") {
        const hi = Number(h.items[2]!.text);
        const lo = Number(h.items[3]!.text);
        return `(_root_.BitVec.extractLsb' ${String(lo)} ${String(hi - lo + 1)} ${toLean(e.items[1]!, locals, false, subst, quantDepth)})`;
      }
      if ((op === "zero_extend" || op === "sign_extend") && h.items[2]!.kind === "atom" && e.items.length === 2) {
        const ext = Number(h.items[2]!.text);
        const inner = inferSort(e.items[1]!, locals);
        if (inner === null || inner.kind !== "bv") {
          translateError = `cannot infer BitVec width for ${op}`;
          return "_root_.False";
        }
        const fn = op === "zero_extend" ? "_root_.BitVec.zeroExtend" : "_root_.BitVec.signExtend";
        return `(${fn} ${String(inner.width + ext)} ${toLean(e.items[1]!, locals, false, subst, quantDepth)})`;
      }
      translateError = `unsupported indexed SMT operator '${op}'`;
      return "_root_.False";
    }

    if (h.kind !== "atom") {
      translateError = "unexpected compound operator";
      return "_root_.False";
    }
    const op = h.text;

    if (op === "let" && e.items.length === 3 && e.items[1]!.kind === "list") {
      const nextLocals = new Map(locals);
      const nextSubst = new Map(subst);
      for (let j = 0; j < e.items[1]!.items.length; j++) {
        const b = e.items[1]!.items[j]!;
        if (b.kind !== "list" || b.items.length !== 2 || b.items[0]!.kind !== "atom") {
          translateError = "malformed let binding";
          return "_root_.False";
        }
        const bName = b.items[0]!.text;
        if (!isValidSmtSymbolName(bName)) {
          translateError = `unsupported let binder name '${bName}'`;
          return "_root_.False";
        }
        const bs = inferSort(b.items[1]!, locals);
        if (bs !== null) nextLocals.set(bName, bs);
        nextSubst.set(bName, toLean(b.items[1]!, locals, false, subst, quantDepth));
      }
      return toLean(e.items[2]!, nextLocals, asProp, nextSubst, quantDepth);
    }

    if ((op === "forall" || op === "exists") && e.items.length === 3 && e.items[1]!.kind === "list") {
      hasQuant = true;
      const nextLocals = new Map(locals);
      const nextSubst = new Map(subst);
      const binders: string[] = [];
      for (let j = 0; j < e.items[1]!.items.length; j++) {
        const b = e.items[1]!.items[j]!;
        if (b.kind !== "list" || b.items.length !== 2 || b.items[0]!.kind !== "atom") {
          translateError = `malformed ${op} binder`;
          return "_root_.False";
        }
        const bName = b.items[0]!.text;
        if (!isValidSmtSymbolName(bName)) {
          translateError = `unsupported ${op} binder name '${bName}'`;
          return "_root_.False";
        }
        const bs = parseSmtSort(b.items[1]!);
        if (bs === null) {
          translateError = `unsupported binder sort in ${op}`;
          return "_root_.False";
        }
        const fresh = allocLeanName("q", bName);
        nextLocals.set(bName, bs);
        nextSubst.set(bName, fresh);
        binders.push(`(${fresh} : ${leanTypeOfSort(bs)})`);
      }
      const q = op === "forall" ? "∀" : "∃";
      return `(${q} ${binders.join(" ")}, ${toLean(e.items[2]!, nextLocals, true, nextSubst, quantDepth + 1)})`;
    }

    if (op === "not" && e.items.length === 2) {
      return asProp ? `(¬ ${toLean(e.items[1]!, locals, true, subst, quantDepth)})` : `(!${toLean(e.items[1]!, locals, false, subst, quantDepth)})`;
    }
    if ((op === "and" || op === "or") && e.items.length >= 2) {
      const sep = op === "and" ? (asProp ? " ∧ " : " && ") : asProp ? " ∨ " : " || ";
      const parts: string[] = [];
      for (let j = 1; j < e.items.length; j++) {
        parts.push(toLean(e.items[j]!, locals, asProp, subst, quantDepth));
      }
      return `(${parts.join(sep)})`;
    }
    if (op === "=>" && e.items.length === 3) {
      const a = toLean(e.items[1]!, locals, asProp, subst, quantDepth);
      const b = toLean(e.items[2]!, locals, asProp, subst, quantDepth);
      return asProp ? `(${a} → ${b})` : `((!${a}) || ${b})`;
    }
    if (op === "xor" && e.items.length === 3) {
      const a = toLean(e.items[1]!, locals, false, subst, quantDepth);
      const b = toLean(e.items[2]!, locals, false, subst, quantDepth);
      return asProp ? `((${a} ^^ ${b}) = _root_.Bool.true)` : `(${a} ^^ ${b})`;
    }
    if (op === "=" && e.items.length === 3) {
      const a = toLean(e.items[1]!, locals, false, subst, quantDepth);
      const b = toLean(e.items[2]!, locals, false, subst, quantDepth);
      return asProp ? `(${a} = ${b})` : `(${a} == ${b})`;
    }
    if (op === "ite" && e.items.length === 4) {
      const c = toLean(e.items[1]!, locals, false, subst, quantDepth);
      const t = toLean(e.items[2]!, locals, asProp, subst, quantDepth);
      const f = toLean(e.items[3]!, locals, asProp, subst, quantDepth);
      return `(if ${c} then ${t} else ${f})`;
    }
    if (
      (op === "bvult" || op === "bvule" || op === "bvugt" || op === "bvuge" || op === "bvslt" || op === "bvsle" || op === "bvsgt" || op === "bvsge") &&
      e.items.length === 3
    ) {
      const a = toLean(e.items[1]!, locals, false, subst, quantDepth);
      const b = toLean(e.items[2]!, locals, false, subst, quantDepth);
      const fn =
        op === "bvult" || op === "bvugt"
          ? "_root_.BitVec.ult"
          : op === "bvule" || op === "bvuge"
            ? "_root_.BitVec.ule"
            : op === "bvslt" || op === "bvsgt"
              ? "_root_.BitVec.slt"
              : "_root_.BitVec.sle";
      const swap = op === "bvugt" || op === "bvuge" || op === "bvsgt" || op === "bvsge";
      const call = swap ? `(${fn} ${b} ${a})` : `(${fn} ${a} ${b})`;
      return asProp ? `(${call} = _root_.Bool.true)` : call;
    }
    if (op === "bvadd" && e.items.length === 3) return `(${toLean(e.items[1]!, locals, false, subst, quantDepth)} + ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvsub" && e.items.length === 3) return `(${toLean(e.items[1]!, locals, false, subst, quantDepth)} - ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvmul" && e.items.length === 3) return `(${toLean(e.items[1]!, locals, false, subst, quantDepth)} * ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvand" && e.items.length === 3) return `(${toLean(e.items[1]!, locals, false, subst, quantDepth)} &&& ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvor" && e.items.length === 3) return `(${toLean(e.items[1]!, locals, false, subst, quantDepth)} ||| ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvxor" && e.items.length === 3) return `(${toLean(e.items[1]!, locals, false, subst, quantDepth)} ^^^ ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvshl" && e.items.length === 3) return `(${toLean(e.items[1]!, locals, false, subst, quantDepth)} <<< ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvlshr" && e.items.length === 3) return `(${toLean(e.items[1]!, locals, false, subst, quantDepth)} >>> ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvashr" && e.items.length === 3) return `(_root_.BitVec.sshiftRight' ${toLean(e.items[1]!, locals, false, subst, quantDepth)} ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "bvnot" && e.items.length === 2) return `(~~~ ${toLean(e.items[1]!, locals, false, subst, quantDepth)})`;
    if (op === "bvneg" && e.items.length === 2) return `(- ${toLean(e.items[1]!, locals, false, subst, quantDepth)})`;
    if (op === "concat" && e.items.length === 3) return `(_root_.BitVec.append ${toLean(e.items[1]!, locals, false, subst, quantDepth)} ${toLean(e.items[2]!, locals, false, subst, quantDepth)})`;
    if (op === "select" && e.items.length === 3) {
      hasUfOrArr = true;
      const fn = toLean(e.items[1]!, locals, false, subst, quantDepth);
      const arg = toLean(e.items[2]!, locals, false, subst, quantDepth);
      if (quantDepth === 0 && e.items[1]!.kind === "atom") {
        recordGroundApp(fn, arg);
      }
      return `(${fn} ${arg})`;
    }
    if (funEnv.has(op) && e.items.length === 2) {
      hasUfOrArr = true;
      usedFuns.add(op);
      const leanFn = funLeanNames.get(op) as string;
      const arg = toLean(e.items[1]!, locals, false, subst, quantDepth);
      if (quantDepth === 0) {
        recordGroundApp(leanFn, arg);
      }
      return `(${leanFn} ${arg})`;
    }

    translateError = `unsupported SMT operator '${op}'`;
    return "_root_.False";
  }

  // Detect top-level array equalities `(= a b)` or `(and (= a b) ...)` for kernel-checked `subst`.
  for (let i = 0; i < asserts.length; i++) {
    const a = asserts[i]!;
    if (a.kind === "list" && a.items.length === 3 && a.items[0]!.kind === "atom" && a.items[0]!.text === "=") {
      if (a.items[1]!.kind === "atom" && a.items[2]!.kind === "atom") {
        const s1 = env.get(a.items[1]!.text);
        const s2 = env.get(a.items[2]!.text);
        if (s1?.kind === "arr" && s2?.kind === "arr" && a.items[1]!.text !== a.items[2]!.text) {
          topArrayEqs.push({
            hypIdx: i,
            lhs: constLeanNames.get(a.items[1]!.text) as string,
            rhs: constLeanNames.get(a.items[2]!.text) as string,
            isConjunct: false,
          });
        }
      }
    } else if (a.kind === "list" && a.items.length >= 3 && a.items[0]!.kind === "atom" && a.items[0]!.text === "and") {
      const first = a.items[1]!;
      if (first.kind === "list" && first.items.length === 3 && first.items[0]!.kind === "atom" && first.items[0]!.text === "=") {
        if (first.items[1]!.kind === "atom" && first.items[2]!.kind === "atom") {
          const s1 = env.get(first.items[1]!.text);
          const s2 = env.get(first.items[2]!.text);
          if (s1?.kind === "arr" && s2?.kind === "arr" && first.items[1]!.text !== first.items[2]!.text) {
            topArrayEqs.push({
              hypIdx: i,
              lhs: constLeanNames.get(first.items[1]!.text) as string,
              rhs: constLeanNames.get(first.items[2]!.text) as string,
              isConjunct: true,
            });
          }
        }
      }
    }
  }

  const hyps: string[] = [];
  for (let i = 0; i < asserts.length; i++) {
    const body = toLean(asserts[i]!, new Map(), true, new Map(), 0);
    if (translateError !== null) {
      return { ok: false, code: "lean-unsupported-expr", message: translateError };
    }
    hyps.push(`  (h${String(i)} : ${body})`);
  }

  const params: string[] = [];
  for (let i = 0; i < constDecls.length; i++) {
    const d = constDecls[i]!;
    if (!usedConsts.has(d.name)) continue;
    if (d.sort.kind === "arr") hasUfOrArr = true;
    params.push(`  (${d.leanName} : ${leanTypeOfSort(d.sort)})`);
  }
  for (let i = 0; i < funDecls.length; i++) {
    const f = funDecls[i]!;
    if (!usedFuns.has(f.name)) continue;
    hasUfOrArr = true;
    const parts: string[] = [];
    for (let j = 0; j < f.params.length; j++) parts.push(leanTypeOfSort(f.params[j]!));
    parts.push(leanTypeOfSort(f.ret));
    params.push(`  (${f.leanName} : ${parts.join(" → ")})`);
  }

  const fragment: VcFragmentKind = hasQuant ? "quantified" : hasUfOrArr ? "qf-uf-array" : "pure-qfbv";

  const tacticLines: string[] = [];
  let ackermannLemmas = 0;

  if (mode === "ackermann" && !hasQuant) {
    // 1. Eliminate top-level array equalities `lhs = rhs` via kernel-checked `subst`.
    const replacedArr = new Map<string, string>();
    for (let i = 0; i < topArrayEqs.length; i++) {
      const eq = topArrayEqs[i]!;
      if (replacedArr.has(eq.lhs)) continue;
      replacedArr.set(eq.lhs, eq.rhs);
      if (eq.isConjunct) {
        tacticLines.push(`  rcases h${String(eq.hypIdx)} with ⟨harr_${String(i)}, h${String(eq.hypIdx)}⟩`);
        tacticLines.push(`  subst ${eq.lhs}`);
      } else {
        tacticLines.push(`  subst ${eq.lhs}`);
      }
      ackermannLemmas += 1;
    }
    if (replacedArr.size > 0) {
      tacticLines.push("  simp only [_root_.eq_self, _root_.true_and] at *");
    }

    // 2. Merge ground argument sets for substituted arrays, then emit kernel-proved `congrArg` lemmas.
    const mergedApps = new Map<string, Set<string>>();
    for (const [fn, argsSet] of appsByFn.entries()) {
      const targetFn = replacedArr.get(fn) ?? fn;
      let dst = mergedApps.get(targetFn);
      if (dst === undefined) {
        dst = new Set<string>();
        mergedApps.set(targetFn, dst);
      }
      for (const a of argsSet) dst.add(a);
    }
    let ci = 0;
    for (const [fn, argsSet] of mergedApps.entries()) {
      const args = Array.from(argsSet);
      for (let i = 0; i < args.length; i++) {
        for (let j = i + 1; j < args.length; j++) {
          tacticLines.push(
            `  have hc_${String(ci++)} : ${args[i]} = ${args[j]} → ${fn} ${args[i]} = ${fn} ${args[j]} := _root_.congrArg ${fn}`,
          );
          ackermannLemmas += 1;
        }
      }
    }
  }

  tacticLines.push("  bv_decide");

  const leanSource = [
    "import Std.Tactic.BVDecide",
    "",
    `theorem ${theoremName}`,
    ...params,
    ...hyps,
    "  : _root_.False := by",
    ...tacticLines,
    "",
    `#print axioms ${theoremName}`,
    "",
  ].join("\n");

  return {
    ok: true,
    theoremName,
    fragment,
    assertionCount: asserts.length,
    ackermannLemmas,
    leanSource,
  };
}

/**
 * Parses Lean `#print axioms <name>` output and verifies zero `sorryAx` and only
 * standard Lean 4 + `bv_decide` axioms.
 */
export function parseLeanAxiomsOutput(
  theoremName: string,
  stdout: string,
): { axioms: string[]; hasSorry: boolean; unexpected: string[] } {
  const m = stdout.match(/depends on axioms:\s*\[([^\]]*)\]/s);
  if (m === null) {
    return { axioms: [], hasSorry: false, unexpected: [] };
  }
  const axioms = (m[1] as string)
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x.length > 0);
  const allowed = new Set<string>([
    "propext",
    "Classical.choice",
    "Quot.sound",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
  ]);
  const nativePrefix = `${theoremName}._native.bv_decide.`;
  let hasSorry = false;
  const unexpected: string[] = [];
  for (let i = 0; i < axioms.length; i++) {
    const ax = axioms[i] as string;
    if (ax === "sorryAx") hasSorry = true;
    if (!allowed.has(ax) && !ax.startsWith(nativePrefix)) {
      unexpected.push(ax);
    }
  }
  return { axioms, hasSorry, unexpected };
}

/** Checks whether `lean` is available on PATH and returns its version string or null. */
export function probeLean(): string | null {
  const r = spawnSync("lean", ["--version"], { encoding: "utf8", timeout: 5000 });
  if (r.error !== undefined || r.status !== 0) return null;
  return (r.stdout ?? "").trim().split(/\r?\n/)[0] ?? null;
}

/**
 * Translates an SMT-LIB2 VC to Lean 4 and runs `lean` (`bv_decide`) on it, failing
 * closed on non-zero exit, `sorryAx`, or unexpected axioms.
 */
export function runLeanBvDecideCheck(
  theoremName: string,
  smt2: string,
  options: LeanBvDecideCheckOptions = {},
): LeanBvDecideCheckResult {
  const mode: LeanEmitMode = options.mode ?? "bare";
  const timeoutMs = clampTimeout(options.timeoutMs);

  const emitted = emitLeanBvDecideModule(theoremName, smt2, mode);
  if (emitted.ok === false) {
    return {
      ok: false,
      status: "unsupported",
      fragment: null,
      ms: 0,
      axioms: [],
      hasSorry: false,
      detail: emitted.message,
    };
  }

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-lean-bv-"));
  try {
    const leanPath = join(tmpDir, `${theoremName}.lean`);
    writeFileSync(leanPath, emitted.leanSource, "utf8");

    const t0 = Date.now();
    const r = spawnSync("lean", [leanPath], {
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
    });
    const ms = Date.now() - t0;

    if (r.error !== undefined) {
      const msg = String(r.error.message ?? r.error);
      if (msg.includes("ENOENT")) {
        return {
          ok: false,
          status: "unavailable",
          fragment: emitted.fragment,
          ms,
          axioms: [],
          hasSorry: false,
          detail: "lean is not installed on PATH",
        };
      }
      if (msg.includes("ETIMEDOUT")) {
        return {
          ok: false,
          status: "timeout",
          fragment: emitted.fragment,
          ms,
          axioms: [],
          hasSorry: false,
          detail: `lean timed out after ${String(timeoutMs)} ms`,
        };
      }
      return {
        ok: false,
        status: "error",
        fragment: emitted.fragment,
        ms,
        axioms: [],
        hasSorry: false,
        detail: msg,
      };
    }

    const stdout = r.stdout ?? "";
    const stderr = r.stderr ?? "";
    if (r.status !== 0) {
      const combined = (stdout + "\n" + stderr).trim();
      const firstErr =
        combined
          .split(/\r?\n/)
          .map((l) => l.trim())
          .find((l) => l.includes("error:") || l.includes("counterexample")) ??
        combined.split(/\r?\n/)[0] ??
        `lean exit ${String(r.status)}`;
      return {
        ok: false,
        status: "failed",
        fragment: emitted.fragment,
        ms,
        axioms: [],
        hasSorry: false,
        detail: firstErr,
      };
    }

    const parsedAx = parseLeanAxiomsOutput(theoremName, stdout);
    if (parsedAx.hasSorry || parsedAx.unexpected.length > 0 || parsedAx.axioms.length === 0) {
      return {
        ok: false,
        status: "error",
        fragment: emitted.fragment,
        ms,
        axioms: parsedAx.axioms,
        hasSorry: parsedAx.hasSorry,
        detail: parsedAx.hasSorry
          ? "Lean proof depends on sorryAx"
          : parsedAx.unexpected.length > 0
            ? `unexpected axioms: ${parsedAx.unexpected.join(", ")}`
            : "missing #print axioms output",
      };
    }

    return {
      ok: true,
      status: "proved",
      fragment: emitted.fragment,
      ms,
      axioms: parsedAx.axioms,
      hasSorry: false,
      detail: `proved (${String(parsedAx.axioms.length)} axioms)`,
    };
  } finally {
    removeDirRecursiveWithRetry(tmpDir);
  }
}
