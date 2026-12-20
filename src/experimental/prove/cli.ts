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
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { MAX_JSON_CHARS, parseJson } from "../../catalog/json.ts";
import { validateContract, type RoutineContract } from "../../catalog/schema.ts";
import { decodeLeaf } from "../../verify/decode-x64.ts";
import { FUNC_V2_PROFILE, profileById, verifyLeafWithStates } from "../../verify/index.ts";
import { parseHexInput } from "../../verify/parse-hex.ts";
import { parseHexWithGaps } from "../../verify/source-map.ts";
import type { ExperimentalFeature, ExperimentalResult } from "../registry.ts";
import { discoverAnatomyProofTarget } from "./anatomy.ts";
import { evaluateCasesJson } from "./eval.ts";
import { formatSpecInfix } from "./format.ts";
import { parseProofHints, type CalleeImplicitParam, type CalleeSummaryHint, type ProofHints } from "./hints.ts";
import { parseAndValidateSpec } from "./schema.ts";
import {
  verifySideChannelX64,
  type CtModelId,
  type SecretErasureStatus,
  type SideChannelReceipt,
  type SideChannelSuccess,
} from "./side-channel/index.ts";
import { emitWasm32ProofVcs } from "./smt-wasm32.ts";
import { buildCalleeScalarBoundObligations, collectCalleeClobberRegs, emitCalleeSummaryEntailmentVcs, emitX64ProofVcs, resolveParamRegBinding, type CalleeExpectedInputBinding, type X64ProveOptions } from "./smt-x64.ts";
import { clampSolverTimeout, resolveSolver, runSmt2, type SolverChoice } from "./solver.ts";
import { DEFAULT_QUANTIFIER_CAP, MAX_QUANTIFIER_CAP, type RoutineSpec, type SpecExpr, type SpecFold, type SpecSort } from "./types.ts";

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
    if (f.name === name && f.value !== null && f.value.length > 0) out.push(f.value);
  }
  return out;
}

function u64HexToDecimal(hex16: string): string {
  // Exact 64-bit unsigned hex -> decimal without BigInt (scriptc --strict safe).
  const digits: number[] = [0];
  for (let i = 0; i < hex16.length; i++) {
    const c = hex16.charCodeAt(i);
    const v = c >= 48 && c <= 57 ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c - 87;
    let carry = v;
    for (let j = 0; j < digits.length; j++) {
      const cur = (digits[j] as number) * 16 + carry;
      digits[j] = cur % 10;
      carry = Math.floor(cur / 10);
    }
    while (carry > 0) {
      digits.push(carry % 10);
      carry = Math.floor(carry / 10);
    }
  }
  let out = "";
  for (let j = digits.length - 1; j >= 0; j--) out += String(digits[j] as number);
  return out;
}

/**
 * Verify via exact S-expression sort inference that every `(bvadd ...)`, `(bvsub ...)`,
 * `(bvult ...)`, `(bvule ...)`, `(bvugt ...)`, and `(bvuge ...)` in `expr` has strictly
 * `bv64` operands (never `bv8`), so rewriting them to `uadd64`/`usub64`/`<`/`<=`/`>`/`>=`
 * is a 100% bit-exact isomorphism.
 */
function checkBv64LinearExpr(
  text: string,
  bv64Vars: Set<string>,
  bv8Vars: Set<string>,
  memVars: Set<string>,
  boolVars: Set<string>,
  ufNames: Set<string>,
): boolean {
  const n = text.length;
  let pos = 0;
  function skipWs(): void {
    while (pos < n) {
      const c = text.charCodeAt(pos);
      if (c === 32 || c === 9 || c === 10 || c === 13) pos += 1;
      else break;
    }
  }
  function inferSort(): "bv64" | "bv8" | "bool" | "mem" | null {
    skipWs();
    if (pos >= n) return null;
    if (text.charCodeAt(pos) !== 40) {
      const start = pos;
      while (pos < n) {
        const c = text.charCodeAt(pos);
        if (c === 32 || c === 9 || c === 10 || c === 13 || c === 40 || c === 41) break;
        pos += 1;
      }
      const tok = text.slice(start, pos);
      if (tok === "true" || tok === "false") return "bool";
      if (tok.startsWith("#x")) {
        if (tok.length === 18) return "bv64";
        if (tok.length === 4) return "bv8";
        return null;
      }
      if (bv64Vars.has(tok)) return "bv64";
      if (bv8Vars.has(tok)) return "bv8";
      if (memVars.has(tok)) return "mem";
      if (boolVars.has(tok)) return "bool";
      return null;
    }
    pos += 1; // '('
    skipWs();
    const headStart = pos;
    while (pos < n) {
      const c = text.charCodeAt(pos);
      if (c === 32 || c === 9 || c === 10 || c === 13 || c === 40 || c === 41) break;
      pos += 1;
    }
    const head = text.slice(headStart, pos);
    const args: ("bv64" | "bv8" | "bool" | "mem")[] = [];
    while (true) {
      skipWs();
      if (pos >= n) return null;
      if (text.charCodeAt(pos) === 41) {
        pos += 1;
        break;
      }
      const a = inferSort();
      if (a === null) return null;
      args.push(a);
    }
    if (head === "assert") return args.length === 1 && args[0] === "bool" ? "bool" : null;
    if (head === "not") return args.length === 1 && args[0] === "bool" ? "bool" : null;
    if (head === "and" || head === "or" || head === "=>") {
      for (let i = 0; i < args.length; i++) if (args[i] !== "bool") return null;
      return "bool";
    }
    if (head === "=") {
      return args.length === 2 && args[0] === args[1] ? "bool" : null;
    }
    if (head === "ite") {
      return args.length === 3 && args[0] === "bool" && args[1] === args[2] ? (args[1] ?? null) : null;
    }
    if (head === "bvadd" || head === "bvsub") {
      return args.length === 2 && args[0] === "bv64" && args[1] === "bv64" ? "bv64" : null;
    }
    if (head === "bvult" || head === "bvule" || head === "bvugt" || head === "bvuge") {
      return args.length === 2 && args[0] === "bv64" && args[1] === "bv64" ? "bool" : null;
    }
    if (head === "select") {
      return args.length === 2 && args[0] === "mem" && args[1] === "bv64" ? "bv8" : null;
    }
    if (head === "store") {
      return args.length === 3 && args[0] === "mem" && args[1] === "bv64" && args[2] === "bv8" ? "mem" : null;
    }
    if (ufNames.has(head)) {
      return args.length === 1 && args[0] === "bv64" ? "bv64" : null;
    }
    return null;
  }
  const s = inferSort();
  skipWs();
  return s === "bool" && pos === n;
}

/**
 * Exact bit-precise isomorphism from linear 64-bit `QF_AUFBV` (`bvadd`/`bvsub`/unsigned
 * comparisons + 8-bit memory arrays + `fold_k` UFs) to `QF_AUFLIA` using exact mod-2^64
 * arithmetic (`uadd64`/`usub64`). Returns `null` if any non-linear BV op, unsupported
 * bit-width, quantifier, or 8-bit arithmetic/comparison appears, so callers fall back
 * to the original `QF_AUFBV` formula with zero soundness gap.
 */
function tryConvertQfBvToQfAuflia(smt: string): string | null {
  if (
    /\b(?:bvand|bvor|bvxor|bvshl|bvlshr|bvashr|bvmul|bvudiv|bvurem|bvsdiv|bvsrem|bvslt|bvsle|bvsgt|bvsge|bvnot|bvneg|extract|concat|zero_extend|sign_extend|forall|exists|let)\b/.test(
      smt,
    )
  ) {
    return null;
  }
  // Reject any bit-vector sort other than 64-bit or 8-bit.
  let bvPos = 0;
  while ((bvPos = smt.indexOf("(_ BitVec ", bvPos)) >= 0) {
    const after = smt.slice(bvPos + 10);
    if (!after.startsWith("64)") && !after.startsWith("8)")) return null;
    bvPos += 10;
  }
  const lines = smt.split("\n");
  const out: string[] = [
    "(set-logic QF_AUFLIA)",
    "(set-option :produce-models false)",
    "(define-fun M64 () Int 18446744073709551616)",
    "(define-fun uadd64 ((a Int) (b Int)) Int (ite (< (+ a b) M64) (+ a b) (- (+ a b) M64)))",
    "(define-fun usub64 ((a Int) (b Int)) Int (ite (>= a b) (- a b) (+ (- a b) M64)))",
  ];
  const rangeAsserts: string[] = [];
  const bv64Vars = new Set<string>();
  const bv8Vars = new Set<string>();
  const memVars = new Set<string>();
  const boolVars = new Set<string>();
  const ufNames = new Set<string>();
  const ufTerms = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.length === 0 || line.startsWith(";") || line.startsWith("(set-logic ") || line.startsWith("(set-option ")) continue;
    let m: RegExpExecArray | null;
    if ((m = /^\(declare-const ([a-zA-Z0-9_]+) \(_ BitVec 64\)\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      bv64Vars.add(nm);
      out.push("(declare-const " + nm + " Int)");
      rangeAsserts.push("(assert (and (<= 0 " + nm + ") (< " + nm + " M64)))");
      continue;
    }
    if ((m = /^\(declare-const ([a-zA-Z0-9_]+) \(_ BitVec 8\)\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      bv8Vars.add(nm);
      out.push("(declare-const " + nm + " Int)");
      rangeAsserts.push("(assert (and (<= 0 " + nm + ") (< " + nm + " 256)))");
      continue;
    }
    if ((m = /^\(declare-const ([a-zA-Z0-9_]+) \(Array \(_ BitVec 64\) \(_ BitVec 8\)\)\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      memVars.add(nm);
      out.push("(declare-const " + nm + " (Array Int Int))");
      continue;
    }
    if ((m = /^\(declare-const ([a-zA-Z0-9_]+) Bool\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      boolVars.add(nm);
      out.push(line);
      continue;
    }
    if ((m = /^\(declare-fun ([a-zA-Z0-9_]+) \(\(_ BitVec 64\)\) \(_ BitVec 64\)\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      ufNames.add(nm);
      out.push("(declare-fun " + nm + " (Int) Int)");
      continue;
    }
    if (line.startsWith("(declare-const ") || line.startsWith("(declare-fun ")) {
      return null;
    }
    if (line === "(check-sat)") {
      for (const ft of ufTerms) {
        rangeAsserts.push("(assert (and (<= 0 " + ft + ") (< " + ft + " M64)))");
      }
      for (let k = 0; k < rangeAsserts.length; k++) out.push(rangeAsserts[k] as string);
      out.push("(check-sat)");
      continue;
    }
    // Exact sort check: every `bvadd`/`bvsub`/`bvult`/`bvule`/`bvugt`/`bvuge` must operate strictly on `bv64`.
    if (!checkBv64LinearExpr(line, bv64Vars, bv8Vars, memVars, boolVars, ufNames)) {
      return null;
    }
    let rw = line
      .replace(/#x([0-9a-fA-F]{16})\b/g, (_all: string, h: string) => u64HexToDecimal(h))
      .replace(/#x([0-9a-fA-F]{2})\b/g, (_all: string, h: string) => String(parseInt(h, 16)))
      .replace(/\bbvadd\b/g, "uadd64")
      .replace(/\bbvsub\b/g, "usub64")
      .replace(/\bbvult\b/g, "<")
      .replace(/\bbvule\b/g, "<=")
      .replace(/\bbvugt\b/g, ">")
      .replace(/\bbvuge\b/g, ">=");
    if (rw.indexOf("#x") >= 0 || rw.indexOf("#b") >= 0) return null;
    let fPos = 0;
    while ((fPos = rw.indexOf("(fold_", fPos)) >= 0) {
      let d = 0;
      let q = fPos;
      for (; q < rw.length; q++) {
        const ch = rw.charCodeAt(q);
        if (ch === 40) d += 1;
        else if (ch === 41) {
          d -= 1;
          if (d === 0) {
            q += 1;
            break;
          }
        }
      }
      ufTerms.add(rw.slice(fPos, q));
      fPos = q;
    }
    out.push(rw);
  }
  return out.join("\n");
}

function solveQfPartFast(
  solver: "z3" | "bitwuzla",
  partSmt: string,
  timeoutMs: number,
): ReturnType<typeof runSmt2> {
  if (solver === "z3") {
    const lia = tryConvertQfBvToQfAuflia(partSmt);
    if (lia !== null) {
      // QF_AUFLIA fast path solves linear 64-bit pointer/fold VCs in ~10-200 ms;
      // cap its attempt at 1500 ms so nested store-chain parts immediately fall back to QF_AUFBV.
      const lr = runSmt2(solver, lia, Math.min(timeoutMs, 1_500));
      if (lr.status === "unsat") return lr;
    }
  }
  return runSmt2(solver, partSmt, timeoutMs);
}

function parseSignedOffsetStr(raw: string): number | null {
  const s = raw.trim();
  if (s.length === 0) return null;
  let neg = false;
  let rest = s;
  if (rest.startsWith("-")) {
    neg = true;
    rest = rest.slice(1);
  } else if (rest.startsWith("+")) {
    rest = rest.slice(1);
  }
  let val: number;
  if (rest.startsWith("0x") || rest.startsWith("0X")) {
    const hex = rest.slice(2);
    if (hex.length === 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
    val = parseInt(hex, 16);
  } else {
    if (!/^\d+$/.test(rest)) return null;
    val = Number(rest);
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
    case "trunc":
      return isPureElemStepExpr(e.x);
    case "bin":
      if (e.binOp === "udiv" || e.binOp === "urem") return false;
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
): { ok: true; summary: CalleeSummaryHint } | { ok: false; result: ExperimentalResult } {
  if (depth > 4) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: "callee verification nesting exceeded max depth 4" })),
    };
  }
  const chain = rawArg.split("|");
  const headParts = (chain[0] as string).split(":");
  if (headParts.length < 3 || headParts.length > 4) {
    return { ok: false, result: usageError("--callee expects <target>:<hex>:<spec>[:<hints>][|<nested-callee>]") };
  }
  const target = parseSignedOffsetStr(headParts[0] as string);
  if (target === null) {
    return { ok: false, result: usageError(`invalid --callee target offset '${headParts[0] as string}'`) };
  }
  const cHexPath = headParts[1] as string;
  const cSpecPath = headParts[2] as string;
  const cHintsPath = headParts.length === 4 && (headParts[3] as string).length > 0 ? (headParts[3] as string) : null;

  const cSpecFile = readBoundedUtf8(cSpecPath, "callee spec");
  if (!cSpecFile.ok) return { ok: false, result: cSpecFile.result };
  const cParsedSpec = parseAndValidateSpec(cSpecFile.text, null);
  if (!cParsedSpec.ok) {
    return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: cParsedSpec.code, message: cParsedSpec.message })) };
  }

  let cHints: ProofHints | null = null;
  if (cHintsPath !== null) {
    const cHintsFile = readBoundedUtf8(cHintsPath, "callee hints");
    if (!cHintsFile.ok) return { ok: false, result: cHintsFile.result };
    const hRes = parseProofHints(cHintsFile.text, cParsedSpec.spec);
    if (!hRes.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: hRes.code, message: hRes.message })) };
    }
    cHints = hRes.hints;
  }

  const cHexFile = readBoundedUtf8(cHexPath, "callee hex");
  if (!cHexFile.ok) return { ok: false, result: cHexFile.result };
  const cParsedHex = parseHexWithGaps(cHexFile.text, cHexPath);
  if (!cParsedHex.ok) {
    return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "hex-invalid", message: cParsedHex.error })) };
  }
  const cBytes = cParsedHex.map.bytes;

  // Security Review Finding 2 (HIGH): bind the verified callee bytes to the EXACT bytes at
  // `callerStart + target` in the caller's linked image (fail closed if out of bounds or mismatched).
  const absCalleeOff = callerStart + target;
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

  const nestedCallees: CalleeSummaryHint[] = [];
  for (let i = 1; i < chain.length; i++) {
    const sub = proveVerifiedCallee(cParsedSpec.spec, cHints, imageBytes, absCalleeOff, chain[i] as string, false, solverChoice, timeoutMs, depth + 1);
    if (!sub.ok) return sub;
    nestedCallees.push(sub.summary);
  }

  const cEmitted = emitX64ProofVcs(cBytes, cParsedSpec.spec, cHints, {
    verifiedCallees: nestedCallees.length > 0 ? nestedCallees : undefined,
  });
  if (!cEmitted.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `callee at ${String(target)} failed VC emission: ${cEmitted.message}` })),
    };
  }

  if (solverChoice !== "none") {
    const resolved = resolveSolver(solverChoice);
    if (!resolved.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: resolved.code, message: resolved.message })) };
    }
    for (let i = 0; i < cEmitted.vcs.length; i++) {
      const vc = cEmitted.vcs[i] as (typeof cEmitted.vcs)[number];
      let r: ReturnType<typeof runSmt2> | null = null;
      if (vc.kind === "proof" && vc.qfParts !== undefined && vc.qfParts.length > 0) {
        let allUnsat = true;
        let sumMs = 0;
        for (let p = 0; p < vc.qfParts.length; p++) {
          const pr = solveQfPartFast(resolved.solver, vc.qfParts[p] as string, timeoutMs);
          sumMs += pr.ms;
          if (pr.status !== "unsat") { allUnsat = false; break; }
        }
        if (allUnsat) r = { status: "unsat", ms: sumMs, detail: "unsat" };
      } else if (vc.kind === "non_vacuity" && vc.qfParts !== undefined && vc.qfParts.length > 0) {
        for (let p = 0; p < vc.qfParts.length; p++) {
          const pr = runSmt2(resolved.solver, vc.qfParts[p] as string, Math.min(timeoutMs, 5000));
          if (pr.status === "sat") {
            r = pr;
            break;
          }
        }
      }
      if (r === null) r = runSmt2(resolved.solver, vc.smt2, timeoutMs);
      const okVc = vc.kind === "non_vacuity" ? r.status === "sat" : r.status === "unsat";
      if (!okVc) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "REFUTED",
              code: "prove-unverified-callee",
              message: `callee at ${String(target)} failed proof on VC '${vc.name}' (${r.status})`,
            }),
          ),
        };
      }
    }
  }

  // Derive sound clobbers directly from decoded callee bytes + callee spec's memory framing.
  const clobberSet = new Set<string>();
  const cClob = collectCalleeClobberRegs(cBytes);
  if (!cClob.ok) {
    return {
      ok: false,
      result: jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-unverified-callee",
          message: `callee at ${String(target)} failed decode while collecting clobbers: ${cClob.message}`,
        }),
      ),
    };
  }
  for (let i = 0; i < cClob.clobbers.length; i++) {
    clobberSet.add(cClob.clobbers[i] as string);
  }
  let calleeStackBytes = cParsedSpec.spec.stackBytes + cParsedSpec.spec.redZoneBytes;
  for (let i = 0; i < nestedCallees.length; i++) {
    const nc = nestedCallees[i] as CalleeSummaryHint;
    for (let j = 0; j < nc.clobbers.length; j++) clobberSet.add(nc.clobbers[j] as string);
    const ncNeed = (nc.tailCall ? 0 : 8) + Math.max(nc.stackBytes ?? 0, 128);
    if (ncNeed > calleeStackBytes) calleeStackBytes = ncNeed;
  }
  const cDecMem = decodeLeaf(cBytes);
  const calleeWritesMem =
    !cDecMem.ok ||
    cDecMem.insns.some((ins) => ins.opName === "push" || ins.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite"));
  const provesMemUnchangedAll = cParsedSpec.spec.ensures.some((e) => e.op === "mem_unchanged_all");
  // `mem_unchanged_all` exempts `[rsp0 - privBytes, rsp0)`, so any callee with a non-zero
  // private stack footprint or any memory-writing instruction clobbers memory.
  if (!provesMemUnchangedAll || calleeStackBytes > 0 || calleeWritesMem) clobberSet.add("mem");

  const implicitParams: CalleeImplicitParam[] = [];
  for (let i = 0; i < cParsedSpec.spec.params.length; i++) {
    const cp = cParsedSpec.spec.params[i] as (typeof cParsedSpec.spec.params)[number];
    const bRes = resolveParamRegBinding(cParsedSpec.spec, cHints, cp.name);
    if (!bRes.ok) {
      return {
        ok: false,
        result: jsonOut(
          EXIT_REFUSED,
          JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-callee-binding-mismatch", message: bRes.message }),
        ),
      };
    }
    if (cp.kind === "int") {
      implicitParams.push({ kind: "int", reg: bRes.reg, sort: cp.sort, min: cp.min, max: cp.max });
    } else {
      let spanReg: string | null = null;
      let spanSort: SpecSort | null = null;
      if (cp.spanParam !== null) {
        const spObj = cParsedSpec.spec.params.find((x) => x.name === cp.spanParam) ?? null;
        const spBind = resolveParamRegBinding(cParsedSpec.spec, cHints, cp.spanParam);
        if (!spBind.ok || spObj === null || spObj.kind !== "int") {
          return {
            ok: false,
            result: jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "ERROR",
                code: "prove-callee-binding-mismatch",
                message: `callee pointer '${cp.name}' span param '${cp.spanParam}' has no valid register binding`,
              }),
            ),
          };
        }
        spanReg = spBind.reg;
        spanSort = spObj.sort;
      }
      implicitParams.push({
        kind: "ptr",
        reg: bRes.reg,
        nullable: cp.nullable,
        spanReg,
        spanSort,
        fixedSpan: cp.fixedSpan,
      });
    }
  }

  // Map callee's proved additive fold specification onto caller's matching fold by slice additivity:
  //   F_callee(rdi, rsi) == F_caller(p, len) - F_caller(p, rdi - p)  when rdi >= p && (rdi - p) + rsi == len.
  const cFold = cParsedSpec.spec.folds.length === 1 ? (cParsedSpec.spec.folds[0] as SpecFold) : null;
  const callerFold = callerSpec.folds.length === 1 ? (callerSpec.folds[0] as SpecFold) : null;
  if (
    cFold === null ||
    callerFold === null ||
    !isAdditiveByteCountFold(cFold) ||
    !isAdditiveByteCountFold(callerFold) ||
    !sameFoldStep(cFold, callerFold)
  ) {
    return {
      ok: false,
      result: jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-unverified-callee",
          message: `callee at ${String(target)} has no compatible proved fold summary for caller`,
        }),
      ),
    };
  }

  const pName = callerFold.ptr;
  const lenName = callerFold.count;
  const fName = callerFold.name;
  const rdi: SpecExpr = { op: "reg", name: "rdi", sort: "u64" };
  const rsi: SpecExpr = { op: "reg", name: "rsi", sort: "u64" };
  const pExpr: SpecExpr = { op: "param", name: pName };
  const lenExpr: SpecExpr = { op: "param", name: lenName };
  const offExpr: SpecExpr = { op: "bin", binOp: "sub", a: rdi, b: pExpr };
  const preOffExpr: SpecExpr = { op: "bin", binOp: "sub", a: { op: "var", name: "__pre_rdi" }, b: pExpr };

  // Find caller state pointer if callee updates a state accumulator (`frame_outside` + `load_u64(post, state, 16)`)
  const stateFrame = cParsedSpec.spec.ensures.find((e) => e.op === "frame_outside");
  const requires: SpecExpr[] = [
    { op: "cmp", cmpOp: "uge", a: rdi, b: pExpr },
    { op: "cmp", cmpOp: "ule", a: rsi, b: lenExpr },
    { op: "cmp", cmpOp: "eq", a: { op: "bin", binOp: "add", a: offExpr, b: rsi }, b: lenExpr },
    // Prove the unread slice [rdi, rdi + rsi) still matches entry memory `s0_mem` before reusing
    // the caller's fold over entry memory for the callee's postcondition.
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
    { calleeParam: cFold.ptr, expectedReg: "rdi" },
    { calleeParam: cFold.count, expectedReg: "rsi" },
  ];

  // Propagate any callee `requires` equality on a callee u32/u64/u8 register param (e.g. `nl_mask == 0x0a0a0a0a` bound to `eax`)
  for (let i = 0; i < cParsedSpec.spec.requires.length; i++) {
    const rq = cParsedSpec.spec.requires[i] as SpecExpr;
    if (rq.op === "cmp" && rq.cmpOp === "eq" && rq.a.op === "param" && rq.b.op === "lit") {
      const pNameRq = (rq.a as { name: string }).name;
      const bRes = resolveParamRegBinding(cParsedSpec.spec, cHints, pNameRq);
      if (bRes.ok && (rq.b.sort === "u8" || rq.b.sort === "u32" || rq.b.sort === "u64")) {
        requires.push({ op: "cmp", cmpOp: "eq", a: { op: "reg", name: bRes.reg, sort: rq.b.sort }, b: rq.b });
      }
    }
  }

  // Propagate every callee scalar parameter `min`/`max` bound as a call-site obligation against
  // the callee's actual argument register before applying its postconditions.
  const scalarBoundsRes = buildCalleeScalarBoundObligations(cParsedSpec.spec, cHints);
  if (!scalarBoundsRes.ok) {
    return {
      ok: false,
      result: jsonOut(
        EXIT_REFUSED,
        JSON.stringify({ ok: false, verdict: "ERROR", code: scalarBoundsRes.code, message: scalarBoundsRes.message }),
      ),
    };
  }
  for (let i = 0; i < scalarBoundsRes.obligations.length; i++) {
    requires.push(scalarBoundsRes.obligations[i] as SpecExpr);
  }

  const ensures: SpecExpr[] = [];
  const claimedCalleeEnsures: SpecExpr[] = [];
  if (provesMemUnchangedAll) {
    // Pure scalar count callee returning `rax == F(len) - F(rdi - p)`
    claimedCalleeEnsures.push({ op: "mem_unchanged_all" });
    claimedCalleeEnsures.push({
      op: "cmp",
      cmpOp: "eq",
      a: { op: "reg", name: "rax", sort: "u64" },
      b: { op: "fold_at", name: cFold.name, index: { op: "param", name: cFold.count } },
    });
    ensures.push({
      op: "cmp",
      cmpOp: "eq",
      a: { op: "reg", name: "rax", sort: "u64" },
      b: {
        op: "bin",
        binOp: "sub",
        a: { op: "fold_at", name: fName, index: lenExpr },
        b: { op: "fold_at", name: fName, index: preOffExpr },
      },
    });
  } else if (stateFrame !== undefined && stateFrame.op === "frame_outside") {
    const stPtr = stateFrame.ptr;
    const callerStBind = resolveParamRegBinding(callerSpec, callerHints, stPtr);
    if (!callerStBind.ok) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-callee-binding-mismatch", message: callerStBind.message })),
      };
    }
    expectedInputBindings.push({ calleeParam: stPtr, expectedReg: callerStBind.reg });
    const preLoad: SpecExpr = { op: "load", width: 8, mem: "pre", ptr: stPtr, off: stateFrame.off };
    const curLoad: SpecExpr = { op: "load", width: 8, mem: "post", ptr: stPtr, off: stateFrame.off };
    claimedCalleeEnsures.push(stateFrame);
    claimedCalleeEnsures.push({
      op: "cmp",
      cmpOp: "eq",
      a: curLoad,
      b: { op: "bin", binOp: "add", a: preLoad, b: { op: "fold_at", name: cFold.name, index: { op: "param", name: cFold.count } } },
    });
    // Prove at the actual call site that the state register still holds caller's `stPtr`!
    requires.push({
      op: "cmp",
      cmpOp: "eq",
      a: { op: "reg", name: callerStBind.reg, sort: "u64" },
      b: { op: "param", name: stPtr },
    });
    requires.push(stateFrame);
    requires.push({
      op: "cmp",
      cmpOp: "eq",
      a: curLoad,
      b: { op: "bin", binOp: "add", a: preLoad, b: { op: "fold_at", name: fName, index: offExpr } },
    });
    ensures.push(stateFrame);
    ensures.push({
      op: "cmp",
      cmpOp: "eq",
      a: curLoad,
      b: { op: "bin", binOp: "add", a: preLoad, b: { op: "fold_at", name: fName, index: lenExpr } },
    });
  } else {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: "prove-unverified-callee", message: `callee at ${String(target)} has unsupported postcondition shape` })),
    };
  }

  // Security Review Finding 3 + Input-Binding Finding (HIGH): check exact callee input bindings
  // match the caller-assumed registers and emit + discharge SMT VCs proving that:
  //   (1) callee's own proved `ensures` actually entails `claimedCalleeEnsures`, and
  //   (2) caller's preconditions + call-site `requires` entail every `callee.requires`.
  const entail = emitCalleeSummaryEntailmentVcs(
    cParsedSpec.spec,
    cHints,
    callerSpec,
    callerHints,
    expectedInputBindings,
    claimedCalleeEnsures,
    requires,
  );
  if (!entail.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: entail.code, message: entail.message })),
    };
  }
  if (solverChoice !== "none") {
    const resolved = resolveSolver(solverChoice);
    if (!resolved.ok) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: resolved.code, message: resolved.message })) };
    }
    for (let i = 0; i < entail.vcs.length; i++) {
      const vc = entail.vcs[i] as (typeof entail.vcs)[number];
      const er = runSmt2(resolved.solver, vc.smt2, timeoutMs);
      if (er.status !== "unsat") {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "REFUTED",
              code: "prove-callee-summary-unentailed",
              message: `callee at ${String(target)} failed summary entailment VC '${vc.name}' (${er.status})`,
            }),
          ),
        };
      }
    }
  }

  return {
    ok: true,
    summary: {
      target,
      tailCall,
      clobbers: Array.from(clobberSet),
      requires,
      ensures,
      stackBytes: calleeStackBytes,
      implicitParams,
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

function loadSpecFromFlags(flags: readonly Flag[]): { ok: true; spec: ReturnType<typeof parseAndValidateSpec> & { ok: true } } | { ok: false; result: ExperimentalResult } {
  const specPath = flagValue(flags, "spec");
  if (specPath === null || specPath.length === 0) {
    return { ok: false, result: usageError("missing required --spec <path>") };
  }
  const specFile = readBoundedUtf8(specPath, "spec");
  if (!specFile.ok) return specFile;

  const contractPath = flagValue(flags, "contract");
  let contractText: string | null = null;
  if (contractPath !== null && contractPath.length > 0) {
    const cFile = readBoundedUtf8(contractPath, "contract");
    if (!cFile.ok) return cFile;
    contractText = cFile.text;
  }

  const parsed = parseAndValidateSpec(specFile.text, contractText);
  if (!parsed.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsed.code, message: parsed.message })),
    };
  }
  return { ok: true, spec: parsed };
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
  return jsonOut(
    EXIT_OK,
    JSON.stringify({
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
    }),
  );
}

function runSpecFmt(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;
  return {
    status: EXIT_OK,
    report: null,
    json: null,
    text: formatSpecInfix(loaded.spec.spec),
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
  return jsonOut(report.ok ? EXIT_OK : EXIT_REFUSED, JSON.stringify(report));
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
  try {
    writeFileSync(tmpPath, content, { flag: "wx", mode: 0o600 });
    renameSync(tmpPath, fullPath);
    return true;
  } catch {
    return false;
  }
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

function runProve(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const targetRaw = flagValue(flags, "target") ?? "linux-x86_64";
  if (targetRaw !== "linux-x86_64" && targetRaw !== "wasm32") {
    return usageError("--target must be 'linux-x86_64' or 'wasm32'");
  }
  const wasmPath = flagValue(flags, "wasm");
  const funcSelector = flagValue(flags, "func");
  if (targetRaw === "wasm32" && (funcSelector === null || funcSelector.length === 0)) {
    return usageError("wasm32 prove requires --func <export-name-or-index>");
  }

  let hexPath: string | null = null;
  let specPath: string;
  let contractPath: string | null = null;
  let hintsPath: string | null = null;
  if (targetRaw === "wasm32" && wasmPath !== null && wasmPath.length > 0) {
    const rawSpec = flagValue(flags, "spec");
    if (rawSpec === null || rawSpec.length === 0) {
      return usageError("missing required --spec <path>");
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
      arch: flagValue(flags, "arch") ?? (targetRaw === "wasm32" ? "wasm32" : null),
      routine: flagValue(flags, "routine"),
    });
    if (!discovered.ok) {
      return discovered.code === "usage"
        ? usageError(discovered.message)
        : jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: discovered.code, message: discovered.message }));
    }
    hexPath = discovered.hexPath;
    specPath = discovered.specPath;
    contractPath = discovered.contractPath;
    hintsPath = discovered.hintsPath;
  }
  const specFile = readBoundedUtf8(specPath, "spec");
  if (!specFile.ok) return specFile.result;

  let contractText: string | null = null;
  let parsedContract: RoutineContract | null = null;
  if (contractPath !== null && contractPath.length > 0) {
    const cFile = readBoundedUtf8(contractPath, "contract");
    if (!cFile.ok) return cFile.result;
    contractText = cFile.text;
  }
  const parsedSpec = parseAndValidateSpec(specFile.text, contractText);
  if (!parsedSpec.ok) {
    return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsedSpec.code, message: parsedSpec.message }));
  }
  if (contractText !== null) {
    const cJson = parseJson(contractText);
    if (!cJson.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-invalid", message: cJson.message }));
    }
    const cValid = validateContract(cJson.value);
    if (!cValid.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-invalid", message: cValid.errors[0]?.message ?? "invalid contract" }));
    }
    if (cValid.value.target !== "linux-x86_64") {
      return jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-unsupported-target",
          message: `x86-64 prover does not support contract target "${cValid.value.target}"`,
        }),
      );
    }
    parsedContract = cValid.value;
  }

  const profileRaw = flagValue(flags, "profile");
  const profile = profileRaw === null ? FUNC_V2_PROFILE : profileById(profileRaw);
  if (profile === null) {
    return usageError(`unknown --profile "${String(profileRaw)}"`);
  }

  let hints: ProofHints | null = null;
  let hintsSha256: string | null = null;
  if (hintsPath !== null && hintsPath.length > 0) {
    const hFile = readBoundedUtf8(hintsPath, "hints");
    if (!hFile.ok) return hFile.result;
    const hRes = parseProofHints(hFile.text, parsedSpec.spec);
    if (!hRes.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: hRes.code, message: hRes.message }));
    }
    if (hRes.hints.target !== targetRaw) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hints-target-mismatch", message: `hints target '${hRes.hints.target}' does not match --target '${targetRaw}'` }));
    }
    hints = hRes.hints;
    hintsSha256 = sha256Utf8(hFile.text);
  }

  let routineBytes: number[] = [];
  let hexBytes: number[] = [];
  let start = 0;
  if (targetRaw === "wasm32") {
    if (wasmPath !== null && wasmPath.length > 0) {
      const wf = readBoundedBytes(wasmPath, "wasm");
      if (!wf.ok) return wf.result;
      routineBytes = wf.bytes;
    } else {
      const hf = readBoundedUtf8(hexPath as string, "hex");
      if (!hf.ok) return hf.result;
      const ph = parseHexInput(hf.text);
      if (!ph.ok) return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hex-invalid", message: ph.error }));
      routineBytes = ph.bytes;
    }
  } else {
    const hexFile = readBoundedUtf8(hexPath as string, "hex");
    if (!hexFile.ok) return hexFile.result;
    const parsedHex = parseHexWithGaps(hexFile.text, hexPath as string);
    if (!parsedHex.ok) {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hex-invalid", message: parsedHex.error }));
    }
    const offRes = parseNonNegIntFlag(flagValue(flags, "offset"), "offset");
    if (!offRes.ok) return offRes.result;
    const lenRes = parseNonNegIntFlag(flagValue(flags, "length"), "length");
    if (!lenRes.ok) return lenRes.result;

    hexBytes = parsedHex.map.bytes;
    start = offRes.value ?? 0;
    const end = lenRes.value !== null ? start + lenRes.value : hexBytes.length;
    if (start > hexBytes.length || end > hexBytes.length || end <= start) {
      return jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          code: "hex-range-invalid",
          message: `slice [${String(start)}, ${String(end)}) is outside hex image of ${String(hexBytes.length)} bytes`,
        }),
      );
    }
    routineBytes = hexBytes.slice(start, end);
  }

  const solverRaw = flagValue(flags, "solver") ?? "auto";
  if (solverRaw !== "none" && solverRaw !== "z3" && solverRaw !== "bitwuzla" && solverRaw !== "auto") {
    return usageError("--solver must be one of none, z3, bitwuzla, auto");
  }
  const solverChoice: SolverChoice = solverRaw;

  const timeoutRaw = flagValue(flags, "timeout-ms");
  let timeoutMs = 15_000;
  if (timeoutRaw !== null) {
    const parsedT = Number(timeoutRaw);
    if (!Number.isFinite(parsedT) || parsedT < 100 || parsedT > 60_000) {
      return usageError("--timeout-ms must be in [100, 60000]");
    }
    timeoutMs = clampSolverTimeout(parsedT);
  }

  const emitDir = flagValue(flags, "emit-smt2");
  if (emitDir !== null && emitDir.length > 0) {
    try {
      const dstStat = lstatSync(emitDir);
      if (dstStat.isSymbolicLink() || !dstStat.isDirectory()) {
        return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-dir-invalid", message: `--emit-smt2 path must be a non-symlink directory: ${emitDir}` }));
      }
    } catch {
      return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-dir-invalid", message: `--emit-smt2 directory does not exist: ${emitDir}` }));
    }
  }

  const fragmentExitRaws = flagValues(flags, "fragment-exit");
  const smtOnlyGate = flags.some((f) => f.name === "smt-only");
  const calleeArgs = flagValues(flags, "callee");
  const tailCalleeArgs = flagValues(flags, "callee-tail");

  if (targetRaw === "wasm32") {
    if (fragmentExitRaws.length > 0 || smtOnlyGate || calleeArgs.length > 0 || tailCalleeArgs.length > 0) {
      return usageError("--fragment-exit, --smt-only, --callee, and --callee-tail are only supported for --target linux-x86_64");
    }
  }

  const modeRaw = flagValue(flags, "mode") ?? "full";
  if (modeRaw !== "full" && modeRaw !== "functional" && modeRaw !== "side-channel") {
    return usageError("--mode must be one of full, functional, side-channel");
  }
  const proofMode: "full" | "functional" | "side-channel" = modeRaw;

  const ctModelRaw = flagValue(flags, "ct-model") ?? "x86_64-doitm-v1";
  if (ctModelRaw !== "x86_64-doitm-v1" && ctModelRaw !== "x86_64-no-mul-v1") {
    return usageError("--ct-model must be one of x86_64-doitm-v1, x86_64-no-mul-v1");
  }
  const ctModel: CtModelId = ctModelRaw;

  const contractSha256 = contractText !== null ? sha256Utf8(contractText) : null;

  const hasSecrets = (parsedSpec.spec.secrets ?? null) !== null;

  if (proofMode === "side-channel" && !hasSecrets) {
    return jsonOut(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        verdict: "ERROR",
        code: "prove-no-secrets-declared",
        message: "--mode side-channel requires a 'secrets' block in spec.json",
      }),
    );
  }
  if (hasSecrets && proofMode !== "functional") {
    if (targetRaw !== "linux-x86_64") {
      return jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-unsupported-target",
          message: `side-channel proofs currently support only --target linux-x86_64, got '${targetRaw}'`,
        }),
      );
    }
    if (parsedContract === null) {
      return jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-contract-required",
          message: "x86-64 side-channel proofs require --contract <path> as the single source of ABI bindings and disjoint_pairs",
        }),
      );
    }
  }

  const fragmentExits: number[] = [];
  for (let i = 0; i < fragmentExitRaws.length; i++) {
    const off = parseSignedOffsetStr(fragmentExitRaws[i] as string);
    if (off === null) {
      return usageError(`invalid --fragment-exit offset '${fragmentExitRaws[i] as string}'`);
    }
    fragmentExits.push(off);
  }

  if (smtOnlyGate && (parsedContract !== null || profileRaw !== null)) {
    return usageError("--smt-only may not be combined with --contract or --profile");
  }

  let sideChannelOk: SideChannelSuccess | null = null;
  const verifiedCallees: CalleeSummaryHint[] = [];
  if (targetRaw === "wasm32" && (calleeArgs.length > 0 || tailCalleeArgs.length > 0)) {
    return usageError("--callee and --callee-tail are not supported for --target wasm32");
  }
  if (targetRaw !== "wasm32") {
    for (let i = 0; i < calleeArgs.length; i++) {
      const cRes = proveVerifiedCallee(parsedSpec.spec, hints, hexBytes, start, calleeArgs[i] as string, false, solverChoice, timeoutMs, 0);
      if (!cRes.ok) return cRes.result;
      verifiedCallees.push(cRes.summary);
    }
    for (let i = 0; i < tailCalleeArgs.length; i++) {
      const cRes = proveVerifiedCallee(parsedSpec.spec, hints, hexBytes, start, tailCalleeArgs[i] as string, true, solverChoice, timeoutMs, 0);
      if (!cRes.ok) return cRes.result;
      verifiedCallees.push(cRes.summary);
    }

    if (!smtOnlyGate) {
      const leafCheck = verifyLeafWithStates(routineBytes, profile, null, parsedContract);
      if (!leafCheck.ok) {
        return jsonOut(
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
        );
      }
      if (hasSecrets && proofMode !== "functional") {
        const scRes = verifySideChannelX64(
          leafCheck.insns,
          leafCheck.states,
          parsedSpec.spec,
          parsedContract as RoutineContract,
          hints,
          profile,
          ctModel,
        );
        if (!scRes.ok) {
          return jsonOut(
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
          );
        }
        sideChannelOk = scRes;
      }
    } else {
      const FORBIDDEN_SMT_ONLY_OPS = new Set<string>(["syscall", "cld", "std", "ud2", "hlt", "cli", "sti", "int", "int3", "sysenter", "sysexit"]);
      const decCheck = decodeLeaf(routineBytes);
      if (decCheck.ok) {
        for (let i = 0; i < decCheck.insns.length; i++) {
          const di = decCheck.insns[i] as (typeof decCheck.insns)[number];
          if (FORBIDDEN_SMT_ONLY_OPS.has(di.opName) || di.lockPrefix) {
            return jsonOut(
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
            );
          }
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

  // Side-channel-only mode with zero Tier-2 SMT erasure obligations needs no SMT solver.
  if (proofMode === "side-channel" && sideChannelOk !== null && sideChannelOk.tier2EraseObligations.length === 0) {
    const codeHashBuf = Buffer.alloc(routineBytes.length);
    for (let i = 0; i < routineBytes.length; i++) codeHashBuf[i] = routineBytes[i] as number;
    const codeSha = "sha256:" + createHash("sha256").update(codeHashBuf).digest("hex");
    return jsonOut(
      EXIT_OK,
      JSON.stringify({
        ok: true,
        verdict: "SIDE_CHANNEL_PROVED",
        code: "ok",
        proof_mode: proofMode,
        profile: profile.id,
        code_bytes: routineBytes.length,
        code_sha256: codeSha,
        contract_sha256: contractSha256,
        spec_sha256: specSha256,
        hints_sha256: hintsSha256,
        vc_set_sha256: null,
        solver: "none",
        solver_version: null,
        vcs: [],
        side_channel: buildSideChannelReceipt("proved"),
      }),
    );
  }

  const effectiveProfileId = smtOnlyGate ? "smt-only" : profile.id;

  const proveOpts: X64ProveOptions = {};
  if (verifiedCallees.length > 0) proveOpts.verifiedCallees = verifiedCallees;
  if (fragmentExits.length > 0) proveOpts.fragmentExits = fragmentExits;
  if (proofMode === "side-channel") proveOpts.eraseOnly = true;

  const emitted =
    targetRaw === "wasm32"
      ? emitWasm32ProofVcs(routineBytes, funcSelector as string, parsedSpec.spec, hints)
      : emitX64ProofVcs(routineBytes, parsedSpec.spec, hints, proveOpts);
  if (!emitted.ok) {
    return jsonOut(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        verdict: emitted.code === "prove-unmodeled-insn" ? "UNMODELED" : "ERROR",
        code: emitted.code,
        proof_mode: proofMode,
        contract_sha256: contractSha256,
        message: emitted.message,
      }),
    );
  }

  if (emitDir !== null && emitDir.length > 0) {
    for (let i = 0; i < emitted.vcs.length; i++) {
      const vc = emitted.vcs[i] as (typeof emitted.vcs)[number];
      if (!writeSmtFileSafe(emitDir, vc.name, vc.smt2)) {
        return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-write-failed", message: `failed to write ${vc.name}.smt2` }));
      }
    }
  }

  if (solverChoice === "none") {
    const vcSummary = emitted.vcs.map((v) => ({ name: v.name, kind: v.kind, status: "emitted", ms: 0, sha256: v.sha256 }));
    const hasPendingTier2 = sideChannelOk !== null && sideChannelOk.tier2EraseObligations.length > 0;
    return jsonOut(
      EXIT_OK,
      JSON.stringify({
        ok: true,
        verdict: "EMITTED",
        code: "ok",
        proof_mode: proofMode,
        profile: effectiveProfileId,
        code_bytes: routineBytes.length,
        insn_count: emitted.insnCount,
        code_sha256: emitted.codeSha256,
        contract_sha256: contractSha256,
        spec_sha256: specSha256,
        hints_sha256: hintsSha256,
        vc_set_sha256: emitted.vcSetSha256,
        solver: "none",
        solver_version: null,
        vcs: vcSummary,
        side_channel: buildSideChannelReceipt(hasPendingTier2 ? "pending" : "proved"),
      }),
    );
  }

  const resolved = resolveSolver(solverChoice);
  if (!resolved.ok) {
    return jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: resolved.code, message: resolved.message }));
  }

  const vcReports: { name: string; kind: string; status: string; ms: number; sha256: string; detail?: string }[] = [];
  let verdict =
    proofMode === "side-channel"
      ? "SIDE_CHANNEL_PROVED"
      : proofMode === "functional" && hasSecrets
        ? "FUNCTIONAL_PROVED"
        : "PROVED";
  let code = "ok";
  for (let i = 0; i < emitted.vcs.length; i++) {
    const vc = emitted.vcs[i] as (typeof emitted.vcs)[number];
    let r: ReturnType<typeof runSmt2> | null = null;
    if (vc.kind === "proof" && vc.qfParts !== undefined && vc.qfParts.length > 0) {
      let allUnsat = true;
      let sumMs = 0;
      for (let p = 0; p < vc.qfParts.length; p++) {
        const pr = solveQfPartFast(resolved.solver, vc.qfParts[p] as string, timeoutMs);
        sumMs += pr.ms;
        if (pr.status !== "unsat") {
          allUnsat = false;
          break;
        }
      }
      if (allUnsat) {
        r = { status: "unsat", ms: sumMs, detail: "unsat" };
      }
    } else if (vc.kind === "non_vacuity" && vc.qfParts !== undefined && vc.qfParts.length > 0) {
      for (let p = 0; p < vc.qfParts.length; p++) {
        const pr = runSmt2(resolved.solver, vc.qfParts[p] as string, Math.min(timeoutMs, 5000));
        if (pr.status === "sat") {
          r = pr;
          break;
        }
      }
    }
    if (r === null) {
      r = runSmt2(resolved.solver, vc.smt2, timeoutMs);
    }
    vcReports.push({ name: vc.name, kind: vc.kind, status: r.status, ms: r.ms, sha256: vc.sha256, detail: r.status === "unsat" || r.status === "sat" ? undefined : r.detail });
    if (vc.kind === "non_vacuity") {
      if (r.status === "unsat") {
        verdict = "VACUOUS";
        code = "prove-vacuous";
        break;
      }
      if (r.status !== "sat") {
        verdict = "UNKNOWN";
        code = "prove-unknown";
        break;
      }
    } else {
      if (r.status === "sat") {
        verdict = "REFUTED";
        code = "prove-refuted";
        break;
      }
      if (r.status !== "unsat") {
        verdict = "UNKNOWN";
        code = "prove-unknown";
        break;
      }
    }
  }

  const ok = verdict === "PROVED" || verdict === "SIDE_CHANNEL_PROVED" || verdict === "FUNCTIONAL_PROVED";
  const erasureStatus: SecretErasureStatus =
    ok
      ? "proved"
      : verdict === "REFUTED"
        ? "failed"
        : sideChannelOk !== null && sideChannelOk.tier2EraseObligations.length > 0
          ? "pending"
          : "proved";
  return jsonOut(
    ok ? EXIT_OK : EXIT_REFUSED,
    JSON.stringify({
      ok,
      verdict,
      code,
      proof_mode: proofMode,
      profile: effectiveProfileId,
      code_bytes: routineBytes.length,
      insn_count: emitted.insnCount,
      code_sha256: emitted.codeSha256,
      contract_sha256: contractSha256,
      spec_sha256: specSha256,
      hints_sha256: hintsSha256,
      vc_set_sha256: emitted.vcSetSha256,
      solver: resolved.solver,
      solver_version: resolved.version,
      vcs: vcReports,
      side_channel: buildSideChannelReceipt(erasureStatus),
    }),
  );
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
      name: "spec-fmt",
      summary: "render a zerolang-spec-v1 spec.json in read-only infix form",
      run: runSpecFmt,
    },
    {
      name: "spec-eval",
      summary: "concretely evaluate a zerolang-spec-v1 spec against known-answer cases",
      run: runSpecEval,
    },
    {
      name: "prove",
      summary: "emit SMT-LIB2 VCs and discharge functional-correctness proofs over x86-64 code",
      run: runProve,
    },
  ],
};
