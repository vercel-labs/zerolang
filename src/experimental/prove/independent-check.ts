/**
 * Step 10 independent proof-check helpers for `--experimental=prove`:
 *   1. `cvc5` Alethe proof generation + `carcara` independent checking (`runCvc5CarcaraCheck`,
 *      `inspectAletheProof`, `verifyAletheProofBinding`, `classifyIndependentCheckVc`,
 *      `parseCvc5ModelOutput`), supporting non-FP quantifier-free and quantified BV/AUF/AUFLIA VCs
 *      bound to the exact original VC and failing closed on FloatingPoint, any `hole`, `trust`,
 *      unsupported rule, `holey`, `invalid`, timeout, binding mismatch, or missing model.
 *   2. Deterministic SMT-LIB2 -> Lean 4 `Std.Tactic.BVDecide` translation and checking
 *      (`emitLeanBvDecideModule`, `runLeanBvDecideCheck`), supporting pure `QF_BV` VCs directly
 *      and `checkVcReduction`-verified quantifier-free UF/Array reductions via Lean-kernel-proved
 *      `subst` and `congrArg` Ackermann congruence lemmas.
 *
 * Uses zero `BigInt`, no shell execution, and erasable TypeScript so Node 24 and
 * `scriptc --strict` share identical behavior.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";

import { removeDirRecursiveWithRetry } from "../../fs-cleanup.ts";
import { hashBinaryFileSha256 } from "./attestation.ts";
import { parseSmtScript, type SExpr } from "./reduction-check.ts";
import {
  DEFAULT_SOLVER_SEED,
  normalizeSolverSeed,
  resolveSolverExecutable,
  solverSpawnEnv,
} from "./solver.ts";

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
  topLevelAssumeCount: number;
  derivesEmptyClause: boolean;
  unsupportedRules: string[];
  parseOk: boolean;
};

export type IndependentVcClassification =
  | {
      ok: true;
      fragment: VcFragmentKind;
      declaredLogic: string | null;
      assertionCount: number;
      declaredConstCount: number;
      hasQuantifiers: boolean;
      hasArrays: boolean;
      hasUninterpretedFuns: boolean;
      hasBitVectors: boolean;
      hasArithmetic: boolean;
      usesFloatingPoint: boolean;
      hasNonStandardExtensions: boolean;
      cvc5CarcaraEligible: boolean;
      ineligibleReason: string | null;
      vcSha256: string;
    }
  | {
      ok: false;
      code: string;
      message: string;
      vcSha256: string;
    };

export type AletheProofBindingResult =
  | {
      ok: true;
      topLevelAssumes: number;
      matchedAssumes: number;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

export type ParsedCvc5ModelResult =
  | {
      ok: true;
      modelSmt2: string;
      definitionCount: number;
    }
  | {
      ok: false;
      code: "missing-model" | "invalid-model";
      message: string;
    };

export type Cvc5CarcaraOptions = {
  granularity?: AletheGranularity;
  rareFile?: string | null;
  timeoutMs?: number;
  rlimit?: number | null;
  seed?: number;
  /** When true (`deployed-execution`), require attested/pinned binaries and refuse workspace or unpinned PATH executables. */
  requireTrusted?: boolean;
  /** Optional explicit executable path for `cvc5`. */
  cvc5Path?: string | null;
  /** Optional explicit executable path for `carcara`. */
  carcaraPath?: string | null;
  /** Optional expected SHA-256 (`sha256:...` or 64-hex) for `carcara` attestation (required under `requireTrusted`). */
  carcaraSha256?: string | null;
  /** Expected verdict (`"unsat"` for proof replay, `"sat"` for model-checked non-vacuity/refutation). Default `"unsat"`. */
  expectedStatus?: "unsat" | "sat";
  /** When true and an `"unsat"` query returns `"sat"`, verify that cvc5 produces a valid counterexample model. */
  requireModelOnSat?: boolean;
};

export type Cvc5CarcaraResult = {
  ok: boolean;
  holeFree: boolean;
  cvc5Status: "unsat" | "sat" | "unknown" | "timeout" | "unavailable" | "unsupported" | "error";
  carcaraVerdict: "valid" | "holey" | "invalid" | "timeout" | "unavailable" | "not_run" | "error";
  solveMs: number;
  checkMs: number;
  proofBytes: number;
  audit: AletheProofAudit | null;
  detail: string;
  fragment: VcFragmentKind | null;
  vcSha256: string;
  problemSha256: string;
  proofSha256: string | null;
  bindingVerified: boolean;
  modelVerified?: boolean;
  modelSmt2?: string | null;
  cvc5BinaryPath?: string | null;
  carcaraBinaryPath?: string | null;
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

function sha256Prefixed(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function normalizeSha256Expectation(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase();
  const hex = trimmed.startsWith("sha256:") ? trimmed.slice(7) : trimmed;
  if (!/^[0-9a-f]{64}$/.test(hex)) return null;
  return "sha256:" + hex;
}

const ALLOWED_VC_COMMANDS: ReadonlySet<string> = new Set([
  "set-logic",
  "set-option",
  "declare-const",
  "declare-fun",
  "define-fun",
  "assert",
  "check-sat",
  "exit",
]);

const FP_THEORY_ATOMS: ReadonlySet<string> = new Set([
  "FloatingPoint",
  "Float16",
  "Float32",
  "Float64",
  "Float128",
  "RoundingMode",
  "RNE",
  "RNA",
  "RTP",
  "RTN",
  "RTZ",
  "roundNearestTiesToEven",
  "roundNearestTiesToAway",
  "roundTowardPositive",
  "roundTowardNegative",
  "roundTowardZero",
  "fp",
  "to_fp",
  "to_fp_unsigned",
]);

const ARITH_THEORY_ATOMS: ReadonlySet<string> = new Set([
  "Int",
  "Real",
  "+",
  "-",
  "*",
  "/",
  "div",
  "mod",
  "abs",
  "<",
  "<=",
  ">",
  ">=",
  "to_int",
  "to_real",
  "is_int",
]);

const BV_THEORY_ATOMS: ReadonlySet<string> = new Set([
  "BitVec",
  "concat",
  "extract",
  "zero_extend",
  "sign_extend",
  "rotate_left",
  "rotate_right",
  "repeat",
]);

const DISALLOWED_ALETHE_RULES: ReadonlySet<string> = new Set([
  "oracle",
  "sorry",
  "admit",
  "axiom",
  "assume_unchecked",
  "undef",
  "unknown",
]);

const HEX_TO_BIN: Readonly<Record<string, string>> = {
  "0": "0000",
  "1": "0001",
  "2": "0010",
  "3": "0011",
  "4": "0100",
  "5": "0101",
  "6": "0110",
  "7": "0111",
  "8": "1000",
  "9": "1001",
  a: "1010",
  b: "1011",
  c: "1100",
  d: "1101",
  e: "1110",
  f: "1111",
};

function hexLiteralToBin(atom: string): string | null {
  if (!/^#x[0-9a-fA-F]+$/.test(atom)) return null;
  let out = "#b";
  for (let i = 2; i < atom.length; i++) {
    const bits = HEX_TO_BIN[atom.charAt(i).toLowerCase()];
    if (bits === undefined) return null;
    out += bits;
  }
  return out;
}

/** Converts an unsigned decimal numeral to a fixed-width `#b...` literal without BigInt. */
function decimalToBinLiteral(dec: string, width: number): string | null {
  if (!/^(?:0|[1-9][0-9]*)$/.test(dec) || !Number.isInteger(width) || width < 1 || width > 4096) {
    return null;
  }
  let digits: number[] = [];
  for (let i = 0; i < dec.length; i++) {
    digits.push(dec.charCodeAt(i) - 48);
  }
  const bits: string[] = [];
  while (digits.length > 0 && !(digits.length === 1 && digits[0] === 0)) {
    let rem = 0;
    const next: number[] = [];
    for (let i = 0; i < digits.length; i++) {
      const cur = rem * 10 + (digits[i] as number);
      const q = Math.floor(cur / 2);
      rem = cur % 2;
      if (next.length > 0 || q > 0) next.push(q);
    }
    bits.push(rem === 1 ? "1" : "0");
    digits = next.length > 0 ? next : [0];
    if (bits.length > width) return null;
  }
  while (bits.length < width) bits.push("0");
  bits.reverse();
  return "#b" + bits.join("");
}

function formatReductionSExpr(expr: SExpr): string {
  if (expr.kind === "atom") return expr.text;
  const parts: string[] = [];
  for (let i = 0; i < expr.items.length; i++) {
    parts.push(formatReductionSExpr(expr.items[i]!));
  }
  return "(" + parts.join(" ") + ")";
}

/**
 * Classifies an SMT-LIB2 verification condition directly from its parsed S-expression AST
 * (immune to comment spoofing) and determines eligibility for non-FP `cvc5` Alethe + Carcara
 * independent replay.
 *
 * Fails closed on malformed SMT-LIB2, empty assertions, disallowed stateful commands,
 * FloatingPoint theory symbols/logics, and non-standard Z3-only extensions (`fp.to_ieee_bv`).
 */
export function classifyIndependentCheckVc(smt2: string): IndependentVcClassification {
  const vcSha256 = sha256Prefixed(smt2);
  const parsed = parseSmtScript(smt2);
  if (parsed.ok === false) {
    return { ok: false, code: "vc-parse-error", message: parsed.message, vcSha256 };
  }
  if (parsed.forms.length === 0) {
    return { ok: false, code: "vc-empty", message: "SMT script is empty", vcSha256 };
  }

  const declaredArrayConsts = new Set<string>();
  const declaredUfs = new Set<string>();
  const usedAssertionAtoms = new Set<string>();
  let declaredLogic: string | null = null;
  let assertionCount = 0;
  let declaredConstCount = 0;
  let seenCheckSat = false;
  let hasQuantifiers = false;
  let hasArrays = false;
  let hasUninterpretedFuns = false;
  let hasBitVectors = false;
  let hasArithmetic = false;
  let usesFloatingPoint = false;
  let hasNonStandardExtensions = false;

  for (let i = 0; i < parsed.forms.length; i++) {
    const cmd = parsed.forms[i]!;
    if (cmd.kind !== "list" || cmd.items.length === 0 || cmd.items[0]!.kind !== "atom") {
      return {
        ok: false,
        code: "vc-malformed-command",
        message: `top-level form[${String(i)}] is not a valid SMT-LIB2 command`,
        vcSha256,
      };
    }
    const head = cmd.items[0]!.text;
    if (!ALLOWED_VC_COMMANDS.has(head)) {
      return {
        ok: false,
        code: "vc-disallowed-command",
        message: `disallowed SMT-LIB2 command '${head}' in independent replay VC`,
        vcSha256,
      };
    }
    if (seenCheckSat && head !== "exit") {
      return {
        ok: false,
        code: "vc-trailing-command",
        message: `unexpected SMT-LIB2 command '${head}' after (check-sat)`,
        vcSha256,
      };
    }
    if (head === "check-sat") {
      if (cmd.items.length !== 1) {
        return { ok: false, code: "vc-malformed-command", message: "malformed (check-sat) command", vcSha256 };
      }
      seenCheckSat = true;
      continue;
    }
    if (head === "exit") {
      if (cmd.items.length !== 1) {
        return { ok: false, code: "vc-malformed-command", message: "malformed (exit) command", vcSha256 };
      }
      continue;
    }
    if (head === "set-logic") {
      if (cmd.items.length !== 2 || cmd.items[1]!.kind !== "atom") {
        return { ok: false, code: "vc-malformed-command", message: "malformed (set-logic ...) command", vcSha256 };
      }
      declaredLogic = cmd.items[1]!.text;
      if (declaredLogic.includes("FP")) {
        usesFloatingPoint = true;
      }
      continue;
    }
    let isDeclOnly = false;
    if (head === "declare-const") {
      if (cmd.items.length !== 3 || cmd.items[1]!.kind !== "atom") {
        return { ok: false, code: "vc-malformed-command", message: "malformed (declare-const ...) command", vcSha256 };
      }
      declaredConstCount += 1;
      isDeclOnly = true;
      const sortNode = cmd.items[2]!;
      if (sortNode.kind === "list" && sortNode.items.length > 0 && sortNode.items[0]!.kind === "atom" && sortNode.items[0]!.text === "Array") {
        declaredArrayConsts.add(cmd.items[1]!.text);
      }
    } else if (head === "declare-fun") {
      if (cmd.items.length !== 4 || cmd.items[1]!.kind !== "atom" || cmd.items[2]!.kind !== "list") {
        return { ok: false, code: "vc-malformed-command", message: "malformed (declare-fun ...) command", vcSha256 };
      }
      isDeclOnly = true;
      if (cmd.items[2]!.items.length === 0) {
        declaredConstCount += 1;
        const retNode = cmd.items[3]!;
        if (retNode.kind === "list" && retNode.items.length > 0 && retNode.items[0]!.kind === "atom" && retNode.items[0]!.text === "Array") {
          declaredArrayConsts.add(cmd.items[1]!.text);
        }
      } else {
        declaredUfs.add(cmd.items[1]!.text);
      }
    } else if (head === "assert") {
      if (cmd.items.length !== 2) {
        return { ok: false, code: "vc-malformed-command", message: "malformed (assert ...) command", vcSha256 };
      }
      assertionCount += 1;
    }

    // Walk AST of declarations and assertions to classify theories.
    const stack: SExpr[] = [cmd];
    while (stack.length > 0) {
      const node = stack.pop()!;
      if (node.kind === "atom") {
        const t = node.text;
        if (t === "fp.to_ieee_bv") {
          hasNonStandardExtensions = true;
          usesFloatingPoint = true;
        } else if (FP_THEORY_ATOMS.has(t) || t.startsWith("fp.")) {
          usesFloatingPoint = true;
        } else if (ARITH_THEORY_ATOMS.has(t)) {
          hasArithmetic = true;
        } else if (!isDeclOnly) {
          usedAssertionAtoms.add(t);
          if (t === "forall" || t === "exists") {
            hasQuantifiers = true;
          } else if (t === "select" || t === "store" || t === "const") {
            hasArrays = true;
          } else if (
            BV_THEORY_ATOMS.has(t) ||
            t.startsWith("bv") ||
            t.startsWith("#x") ||
            t.startsWith("#b")
          ) {
            hasBitVectors = true;
          }
        }
        continue;
      }
      for (let j = node.items.length - 1; j >= 0; j--) {
        stack.push(node.items[j]!);
      }
    }
  }

  for (const arrName of declaredArrayConsts) {
    if (usedAssertionAtoms.has(arrName)) {
      hasArrays = true;
      break;
    }
  }
  for (const ufName of declaredUfs) {
    if (usedAssertionAtoms.has(ufName)) {
      hasUninterpretedFuns = true;
      break;
    }
  }

  if (assertionCount === 0) {
    return { ok: false, code: "vc-empty-assertions", message: "SMT script contains no assertions", vcSha256 };
  }

  const fragment: VcFragmentKind = hasQuantifiers
    ? "quantified"
    : hasArrays || hasUninterpretedFuns
      ? "qf-uf-array"
      : "pure-qfbv";

  let ineligibleReason: string | null = null;
  if (usesFloatingPoint) {
    ineligibleReason =
      "FloatingPoint VCs are unsupported for hole-free cvc5 Alethe + Carcara independent proof replay";
  } else if (hasNonStandardExtensions) {
    ineligibleReason =
      "VC uses non-standard SMT-LIB2 extension (fp.to_ieee_bv) unsupported by cvc5 Alethe replay";
  }

  return {
    ok: true,
    fragment,
    declaredLogic,
    assertionCount,
    declaredConstCount,
    hasQuantifiers,
    hasArrays,
    hasUninterpretedFuns,
    hasBitVectors,
    hasArithmetic,
    usesFloatingPoint,
    hasNonStandardExtensions,
    cvc5CarcaraEligible: ineligibleReason === null,
    ineligibleReason,
    vcSha256,
  };
}

function unwrapAletheProofForms(forms: SExpr[]): SExpr[] | null {
  if (forms.length === 0) return null;
  if (forms.length === 1 && forms[0]!.kind === "list") {
    const outer = forms[0]!.items;
    if (outer.length === 0) return null;
    if (outer[0]!.kind === "list") {
      return outer;
    }
  }
  return forms;
}

function unquoteSmtString(atomText: string): string | null {
  if (atomText.length >= 2 && atomText.charAt(0) === '"' && atomText.charAt(atomText.length - 1) === '"') {
    return atomText.slice(1, -1).replace(/""/g, '"');
  }
  return null;
}

/**
 * Inspects an Alethe proof text via strict S-expression parsing without external dependencies,
 * counting total steps, top-level assumes, `:rule hole` / `:rule trust*` / unsupported rules,
 * `bv_bitblast_step_*` steps, cited RARE rules, anchor balance, and whether top-level `(cl)` is derived.
 */
export function inspectAletheProof(proofText: string): AletheProofAudit {
  let stepCount = 0;
  let holeCount = 0;
  let trustCount = 0;
  let bvBitblastStepCount = 0;
  let rareRewriteCount = 0;
  let topLevelAssumeCount = 0;
  let derivesEmptyClause = false;
  const uniqueRulesSet = new Set<string>();
  const citedRareSet = new Set<string>();
  const unsupportedRulesSet = new Set<string>();

  const parsed = parseSmtScript(proofText);
  if (parsed.ok === false) {
    return {
      stepCount: 0,
      holeCount: 0,
      trustCount: 0,
      bvBitblastStepCount: 0,
      rareRewriteCount: 0,
      citedRareRules: [],
      uniqueRules: [],
      topLevelAssumeCount: 0,
      derivesEmptyClause: false,
      unsupportedRules: [],
      parseOk: false,
    };
  }

  const forms = unwrapAletheProofForms(parsed.forms);
  if (forms === null) {
    return {
      stepCount: 0,
      holeCount: 0,
      trustCount: 0,
      bvBitblastStepCount: 0,
      rareRewriteCount: 0,
      citedRareRules: [],
      uniqueRules: [],
      topLevelAssumeCount: 0,
      derivesEmptyClause: false,
      unsupportedRules: [],
      parseOk: false,
    };
  }

  const anchorStack: string[] = [];
  let parseOk = true;

  for (let i = 0; i < forms.length; i++) {
    const form = forms[i]!;
    if (form.kind !== "list" || form.items.length === 0 || form.items[0]!.kind !== "atom") {
      parseOk = false;
      break;
    }
    const head = form.items[0]!.text;
    if (head === "define-fun") {
      continue;
    }
    if (head === "assume") {
      if (form.items.length !== 3 || form.items[1]!.kind !== "atom") {
        parseOk = false;
        break;
      }
      if (anchorStack.length === 0) {
        topLevelAssumeCount += 1;
      }
      continue;
    }
    if (head === "anchor") {
      let stepId: string | null = null;
      for (let j = 1; j + 1 < form.items.length; j += 2) {
        const k = form.items[j]!;
        const v = form.items[j + 1]!;
        if (k.kind === "atom" && k.text === ":step" && v.kind === "atom") {
          stepId = v.text;
        }
      }
      if (stepId === null) {
        parseOk = false;
        break;
      }
      anchorStack.push(stepId);
      continue;
    }
    if (head === "step") {
      if (form.items.length < 5 || form.items[1]!.kind !== "atom" || form.items[2]!.kind !== "list") {
        parseOk = false;
        break;
      }
      stepCount += 1;
      const stepId = form.items[1]!.text;
      const clause = form.items[2]!;
      if (anchorStack.length > 0 && anchorStack[anchorStack.length - 1] === stepId) {
        anchorStack.pop();
      }
      if (
        anchorStack.length === 0 &&
        clause.items.length === 1 &&
        clause.items[0]!.kind === "atom" &&
        clause.items[0]!.text === "cl"
      ) {
        derivesEmptyClause = true;
      }

      let foundRule: string | null = null;
      let argsList: SExpr[] | null = null;
      for (let j = 3; j + 1 < form.items.length; j += 2) {
        const k = form.items[j]!;
        const v = form.items[j + 1]!;
        if (k.kind !== "atom") continue;
        if (k.text === ":rule" && v.kind === "atom") {
          foundRule = v.text;
        } else if (k.text === ":args" && v.kind === "list") {
          argsList = v.items;
        }
      }
      if (foundRule === null || foundRule.length === 0) {
        parseOk = false;
        break;
      }
      uniqueRulesSet.add(foundRule);
      if (foundRule === "hole") {
        holeCount += 1;
      } else if (foundRule === "trust" || foundRule.startsWith("trust_")) {
        trustCount += 1;
      } else if (DISALLOWED_ALETHE_RULES.has(foundRule) || foundRule.startsWith("oracle_")) {
        unsupportedRulesSet.add(foundRule);
      } else if (foundRule.startsWith("bv_bitblast_step_")) {
        bvBitblastStepCount += 1;
      } else if (foundRule === "rare_rewrite") {
        rareRewriteCount += 1;
        if (argsList !== null && argsList.length > 0 && argsList[0]!.kind === "atom") {
          const ruleName = unquoteSmtString(argsList[0]!.text);
          if (ruleName !== null && /^[A-Za-z0-9_-]+$/.test(ruleName)) {
            citedRareSet.add(ruleName);
          }
        }
      }
      continue;
    }
    parseOk = false;
    break;
  }

  if (anchorStack.length !== 0) {
    parseOk = false;
  }

  return {
    stepCount,
    holeCount,
    trustCount,
    bvBitblastStepCount,
    rareRewriteCount,
    citedRareRules: Array.from(citedRareSet).sort(),
    uniqueRules: Array.from(uniqueRulesSet).sort(),
    topLevelAssumeCount,
    derivesEmptyClause,
    unsupportedRules: Array.from(unsupportedRulesSet).sort(),
    parseOk,
  };
}

const MAX_NORMALIZE_DEPTH = 256;
const MAX_NORMALIZE_NODES = 65_536;
const MAX_NORMALIZE_CHARS = 1_048_576;
const MAX_NAMED_TERMS_TOTAL_CHARS = 4 * 1024 * 1024;
const MAX_NAMED_TERMS_COUNT = 65_536;

type NormalizeBudget = {
  remainingNodes: number;
  remainingChars: number;
  exceeded: boolean;
};

type NamedTermsState = {
  terms: Map<string, string>;
  totalChars: number;
};

function createNormalizeBudget(): NormalizeBudget {
  return {
    remainingNodes: MAX_NORMALIZE_NODES,
    remainingChars: MAX_NORMALIZE_CHARS,
    exceeded: false,
  };
}

function chargeNormalizeChars(budget: NormalizeBudget, count: number): boolean {
  if (budget.exceeded) return false;
  if (count < 0 || count > budget.remainingChars) {
    budget.remainingChars = 0;
    budget.exceeded = true;
    return false;
  }
  budget.remainingChars -= count;
  return true;
}

function formatReductionSExprBounded(expr: SExpr, budget: NormalizeBudget, depth: number): string {
  if (budget.exceeded || depth > MAX_NORMALIZE_DEPTH || budget.remainingNodes <= 0) {
    budget.exceeded = true;
    return "";
  }
  budget.remainingNodes -= 1;
  if (expr.kind === "atom") {
    if (!chargeNormalizeChars(budget, expr.text.length)) return "";
    return expr.text;
  }
  if (expr.items.length === 0) {
    if (!chargeNormalizeChars(budget, 2)) return "";
    return "()";
  }
  const sepChars = 2 + (expr.items.length > 1 ? expr.items.length - 1 : 0);
  if (!chargeNormalizeChars(budget, sepChars)) return "";
  const parts: string[] = [];
  for (let i = 0; i < expr.items.length; i++) {
    const child = expr.items[i];
    if (child === undefined) continue;
    parts.push(formatReductionSExprBounded(child, budget, depth + 1));
    if (budget.exceeded) return "";
  }
  return "(" + parts.join(" ") + ")";
}

function normalizeAletheToString(
  expr: SExpr,
  namedState: NamedTermsState | null,
  letEnv: ReadonlyMap<string, string>,
  expandLets: boolean,
  budget: NormalizeBudget,
  depth: number,
): string {
  if (budget.exceeded || depth > MAX_NORMALIZE_DEPTH || budget.remainingNodes <= 0) {
    budget.exceeded = true;
    return "";
  }
  budget.remainingNodes -= 1;
  if (expr.kind === "atom") {
    const letVal = letEnv.get(expr.text);
    if (letVal !== undefined) {
      if (!chargeNormalizeChars(budget, letVal.length)) return "";
      return letVal;
    }
    if (namedState !== null && expr.text.startsWith("@")) {
      const def = namedState.terms.get(expr.text);
      if (def !== undefined) {
        if (!chargeNormalizeChars(budget, def.length)) return "";
        return def;
      }
    }
    if (expr.text.startsWith("#x")) {
      const bin = hexLiteralToBin(expr.text);
      if (bin !== null) {
        if (!chargeNormalizeChars(budget, bin.length)) return "";
        return bin;
      }
    }
    if (!chargeNormalizeChars(budget, expr.text.length)) return "";
    return expr.text;
  }

  if (expr.items.length === 0) {
    if (!chargeNormalizeChars(budget, 2)) return "";
    return "()";
  }
  const head = expr.items[0];
  if (head === undefined) {
    if (!chargeNormalizeChars(budget, 2)) return "";
    return "()";
  }

  // Normalize `(_ bv<N> <W>)` to canonical `#b...`.
  if (head.kind === "atom" && head.text === "_" && expr.items.length === 3) {
    const bvAtom = expr.items[1];
    const wAtom = expr.items[2];
    if (
      bvAtom !== undefined &&
      wAtom !== undefined &&
      bvAtom.kind === "atom" &&
      wAtom.kind === "atom" &&
      /^bv(?:0|[1-9][0-9]*)$/.test(bvAtom.text) &&
      /^[1-9][0-9]*$/.test(wAtom.text)
    ) {
      const bin = decimalToBinLiteral(bvAtom.text.slice(2), Number(wAtom.text));
      if (bin !== null) {
        if (!chargeNormalizeChars(budget, bin.length)) return "";
        return bin;
      }
    }
  }

  // Strip `(! <term> :named @p_N ...)` annotations and record `@p_N` DAG terms under cumulative size cap.
  if (head.kind === "atom" && head.text === "!" && expr.items.length >= 2) {
    const innerArg = expr.items[1];
    if (innerArg === undefined) {
      if (!chargeNormalizeChars(budget, 2)) return "";
      return "()";
    }
    const inner = normalizeAletheToString(innerArg, namedState, letEnv, expandLets, budget, depth + 1);
    if (budget.exceeded) return "";
    if (namedState !== null) {
      for (let j = 2; j + 1 < expr.items.length; j += 2) {
        const k = expr.items[j];
        const v = expr.items[j + 1];
        if (k !== undefined && v !== undefined && k.kind === "atom" && k.text === ":named" && v.kind === "atom") {
          const prev = namedState.terms.get(v.text);
          const prevLen = prev !== undefined ? prev.length : 0;
          const nextTotal = namedState.totalChars - prevLen + inner.length;
          if (
            (prev === undefined && namedState.terms.size >= MAX_NAMED_TERMS_COUNT) ||
            nextTotal > MAX_NAMED_TERMS_TOTAL_CHARS
          ) {
            budget.exceeded = true;
            return "";
          }
          namedState.terms.set(v.text, inner);
          namedState.totalChars = nextTotal;
        }
      }
    }
    return inner;
  }

  // Capture-avoiding `(let ((v e) ...) body)` expansion when matching cvc5's parsed assumptions.
  if (expandLets && head.kind === "atom" && head.text === "let" && expr.items.length === 3) {
    const bindList = expr.items[1];
    const bodyArg = expr.items[2];
    if (bindList !== undefined && bodyArg !== undefined && bindList.kind === "list") {
      const nextEnv = new Map(letEnv);
      for (let j = 0; j < bindList.items.length; j++) {
        const b = bindList.items[j];
        if (b !== undefined && b.kind === "list" && b.items.length === 2) {
          const bName = b.items[0];
          const bVal = b.items[1];
          if (bName !== undefined && bVal !== undefined && bName.kind === "atom") {
            const val = normalizeAletheToString(bVal, namedState, letEnv, expandLets, budget, depth + 1);
            if (budget.exceeded) return "";
            nextEnv.set(bName.text, val);
          }
        }
      }
      return normalizeAletheToString(bodyArg, namedState, nextEnv, expandLets, budget, depth + 1);
    }
  }

  // Respect quantifier/lambda variable shadowing when expanding outer `let` bindings.
  if (
    head.kind === "atom" &&
    (head.text === "forall" || head.text === "exists" || head.text === "lambda") &&
    expr.items.length === 3
  ) {
    const bindList = expr.items[1];
    const bodyArg = expr.items[2];
    if (bindList !== undefined && bodyArg !== undefined && bindList.kind === "list") {
      const nextEnv = new Map(letEnv);
      for (let j = 0; j < bindList.items.length; j++) {
        const b = bindList.items[j];
        if (b !== undefined && b.kind === "list" && b.items.length === 2) {
          const bName = b.items[0];
          if (bName !== undefined && bName.kind === "atom") {
            nextEnv.delete(bName.text);
          }
        }
      }
      const bindStr = formatReductionSExprBounded(bindList, budget, depth + 1);
      if (budget.exceeded) return "";
      const normBody = normalizeAletheToString(bodyArg, namedState, nextEnv, expandLets, budget, depth + 1);
      if (budget.exceeded) return "";
      if (!chargeNormalizeChars(budget, head.text.length + 4)) return "";
      return `(${head.text} ${bindStr} ${normBody})`;
    }
  }

  const sepChars = 2 + (expr.items.length > 1 ? expr.items.length - 1 : 0);
  if (!chargeNormalizeChars(budget, sepChars)) return "";
  const outItems: string[] = [];
  for (let i = 0; i < expr.items.length; i++) {
    const child = expr.items[i];
    if (child === undefined) continue;
    outItems.push(normalizeAletheToString(child, namedState, letEnv, expandLets, budget, depth + 1));
    if (budget.exceeded) return "";
  }
  return "(" + outItems.join(" ") + ")";
}

/**
 * Verifies that an Alethe proof is strictly bound to the exact original VC:
 *  - Every top-level `(assume <id> <formula>)` matches an `(assert ...)` or `(define-fun ...)`
 *    equation from `vcSmt2` (after stripping `:named @p_N` DAG wrappers and normalizing BV literals).
 *  - Every `(anchor ...)` subproof is balanced and closed.
 *  - A top-level empty clause `(cl)` is derived.
 *
 * Fails closed on any unverified assumption, malformed proof, unclosed anchor, missing `(cl)`,
 * or expanded-size normalization budget overflow (preventing exponential `let`/`:named` blowup).
 */
export function verifyAletheProofBinding(vcSmt2: string, proofText: string): AletheProofBindingResult {
  const vcParsed = parseSmtScript(vcSmt2);
  if (vcParsed.ok === false) {
    return { ok: false, code: "binding-vc-parse", message: vcParsed.message };
  }
  const prfParsed = parseSmtScript(proofText);
  if (prfParsed.ok === false) {
    return { ok: false, code: "binding-proof-parse", message: prfParsed.message };
  }
  const prfForms = unwrapAletheProofForms(prfParsed.forms);
  if (prfForms === null) {
    return { ok: false, code: "binding-proof-empty", message: "Alethe proof is empty" };
  }

  const vcAllowedAssumes = new Set<string>();
  const emptyEnv = new Map<string, string>();
  for (let i = 0; i < vcParsed.forms.length; i++) {
    const cmd = vcParsed.forms[i]!;
    if (cmd.kind !== "list" || cmd.items.length === 0 || cmd.items[0]!.kind !== "atom") continue;
    const head = cmd.items[0]!.text;
    if (head === "assert" && cmd.items.length === 2) {
      const assertBody = cmd.items[1];
      if (assertBody === undefined) continue;
      const bRaw = createNormalizeBudget();
      const rawNorm = normalizeAletheToString(assertBody, null, emptyEnv, false, bRaw, 0);
      if (bRaw.exceeded) {
        return { ok: false, code: "binding-budget", message: "VC assertion exceeded normalization budget" };
      }
      vcAllowedAssumes.add(rawNorm);

      const bExp = createNormalizeBudget();
      const expNorm = normalizeAletheToString(assertBody, null, emptyEnv, true, bExp, 0);
      if (bExp.exceeded) {
        return { ok: false, code: "binding-budget", message: "VC assertion let-expansion exceeded normalization budget" };
      }
      vcAllowedAssumes.add(expNorm);
    } else if (
      head === "define-fun" &&
      cmd.items.length === 5 &&
      cmd.items[1]!.kind === "atom" &&
      cmd.items[2]!.kind === "list"
    ) {
      const fnName = cmd.items[1]!;
      const params = cmd.items[2]!;
      const defBody = cmd.items[4];
      if (defBody === undefined) continue;
      const bBody = createNormalizeBudget();
      const paramsStr = params.items.length === 0 ? "" : formatReductionSExprBounded(params, bBody, 0);
      const bodyNorm = normalizeAletheToString(defBody, null, emptyEnv, true, bBody, 0);
      if (bBody.exceeded) {
        return { ok: false, code: "binding-budget", message: "VC define-fun body exceeded normalization budget" };
      }
      const rhs = params.items.length === 0 ? bodyNorm : `(lambda ${paramsStr} ${bodyNorm})`;
      vcAllowedAssumes.add(`(= ${fnName.text} ${rhs})`);
    }
  }

  if (vcAllowedAssumes.size === 0) {
    return { ok: false, code: "binding-vc-empty", message: "original VC has no assertions to bind" };
  }

  const namedState: NamedTermsState = { terms: new Map<string, string>(), totalChars: 0 };
  const anchorStack: string[] = [];
  let topLevelAssumes = 0;
  let matchedAssumes = 0;
  let derivesEmptyClause = false;

  for (let i = 0; i < prfForms.length; i++) {
    const form = prfForms[i]!;
    if (form.kind !== "list" || form.items.length === 0 || form.items[0]!.kind !== "atom") {
      return { ok: false, code: "binding-proof-malformed", message: `malformed proof form[${String(i)}]` };
    }
    const head = form.items[0]!.text;
    if (head === "define-fun") continue;
    if (head === "anchor") {
      let stepId: string | null = null;
      for (let j = 1; j + 1 < form.items.length; j += 2) {
        const k = form.items[j]!;
        const v = form.items[j + 1]!;
        if (k.kind === "atom" && k.text === ":step" && v.kind === "atom") {
          stepId = v.text;
        }
      }
      if (stepId === null) {
        return { ok: false, code: "binding-proof-malformed", message: "anchor step missing :step id" };
      }
      anchorStack.push(stepId);
      continue;
    }
    if (head === "assume") {
      if (form.items.length !== 3 || form.items[1]!.kind !== "atom") {
        return { ok: false, code: "binding-proof-malformed", message: "malformed assume step in Alethe proof" };
      }
      const assumeBody = form.items[2];
      if (assumeBody === undefined) {
        return { ok: false, code: "binding-proof-malformed", message: "malformed assume body in Alethe proof" };
      }
      const b = createNormalizeBudget();
      const key = normalizeAletheToString(assumeBody, namedState, emptyEnv, true, b, 0);
      if (b.exceeded) {
        return { ok: false, code: "binding-budget", message: "Alethe assume formula exceeded normalization budget" };
      }
      if (anchorStack.length === 0) {
        topLevelAssumes += 1;
        if (!vcAllowedAssumes.has(key)) {
          return {
            ok: false,
            code: "binding-assume-mismatch",
            message: `Alethe proof top-level assume '${form.items[1]!.text}' is not in the original VC`,
          };
        }
        matchedAssumes += 1;
      }
      continue;
    }
    if (head === "step") {
      if (form.items.length < 5 || form.items[1]!.kind !== "atom" || form.items[2]!.kind !== "list") {
        return { ok: false, code: "binding-proof-malformed", message: "malformed step in Alethe proof" };
      }
      const stepId = form.items[1]!.text;
      const clause = form.items[2]!;
      if (anchorStack.length > 0 && anchorStack[anchorStack.length - 1] === stepId) {
        anchorStack.pop();
      }
      if (
        anchorStack.length === 0 &&
        clause.items.length === 1 &&
        clause.items[0]!.kind === "atom" &&
        clause.items[0]!.text === "cl"
      ) {
        derivesEmptyClause = true;
      }
      // Record any `:named @p_N` subterms introduced inside steps so later steps/assumes resolve them.
      const b = createNormalizeBudget();
      normalizeAletheToString(clause, namedState, emptyEnv, false, b, 0);
      if (b.exceeded) {
        return { ok: false, code: "binding-budget", message: "Alethe step clause exceeded normalization budget" };
      }
      continue;
    }
    return { ok: false, code: "binding-proof-malformed", message: `unexpected Alethe form '${head}'` };
  }

  if (anchorStack.length !== 0) {
    return { ok: false, code: "binding-unclosed-anchor", message: "Alethe proof has unclosed anchor subproof" };
  }
  if (!derivesEmptyClause) {
    return {
      ok: false,
      code: "binding-no-empty-clause",
      message: "Alethe proof does not derive top-level empty clause (cl)",
    };
  }
  return { ok: true, topLevelAssumes, matchedAssumes };
}

/**
 * Parses and validates a `cvc5` `sat` + `(get-model)` stdout response.
 * Fails closed when the model is missing, an `(error ...)` form, malformed, or empty when
 * constants were declared.
 */
export function parseCvc5ModelOutput(
  stdout: string,
  requireNonEmptyModel: boolean = true,
): ParsedCvc5ModelResult {
  const nl = stdout.indexOf("\n");
  const firstLine = (nl >= 0 ? stdout.slice(0, nl) : stdout).trim();
  if (firstLine !== "sat") {
    return { ok: false, code: "missing-model", message: `expected sat output before model; got '${firstLine}'` };
  }
  const rest = (nl >= 0 ? stdout.slice(nl + 1) : "").trim();
  if (rest.length === 0) {
    return { ok: false, code: "missing-model", message: "cvc5 returned sat with missing model" };
  }
  const parsed = parseSmtScript(rest);
  if (parsed.ok === false) {
    return { ok: false, code: "invalid-model", message: `failed to parse cvc5 model: ${parsed.message}` };
  }
  if (parsed.forms.length !== 1 || parsed.forms[0]!.kind !== "list") {
    return { ok: false, code: "invalid-model", message: "cvc5 model output must be a single S-expression list" };
  }
  const root = parsed.forms[0]!;
  if (root.items.length > 0 && root.items[0]!.kind === "atom" && root.items[0]!.text === "error") {
    return { ok: false, code: "missing-model", message: `cvc5 model error: ${formatReductionSExpr(root)}` };
  }

  let defs: SExpr[] = root.items;
  if (defs.length > 0 && defs[0]!.kind === "atom" && defs[0]!.text === "model") {
    defs = defs.slice(1);
  }
  let definitionCount = 0;
  for (let i = 0; i < defs.length; i++) {
    const item = defs[i]!;
    if (
      item.kind !== "list" ||
      item.items.length < 4 ||
      item.items[0]!.kind !== "atom" ||
      (item.items[0]!.text !== "define-fun" && item.items[0]!.text !== "declare-fun" && item.items[0]!.text !== "forall")
    ) {
      return { ok: false, code: "invalid-model", message: `unexpected entry inside cvc5 model at index ${String(i)}` };
    }
    if (item.items[0]!.text === "define-fun") {
      definitionCount += 1;
    }
  }
  if (requireNonEmptyModel && definitionCount === 0) {
    return { ok: false, code: "missing-model", message: "cvc5 returned sat with empty model for declared symbols" };
  }
  return { ok: true, modelSmt2: rest, definitionCount };
}

/**
 * Evaluates a Carcara stdout/stderr + exit status together with the Alethe proof audit.
 * Fails closed on any `holey` or `invalid` verdict, any non-zero exit code, any parse failure,
 * missing empty clause `(cl)`, any `:rule hole` / `:rule trust*` / unsupported rule, or
 * `:rule rare_rewrite` without a `--rare-file`.
 */
export function evaluateCarcaraOutput(
  exitStatus: number | null,
  stdout: string,
  stderr: string,
  audit: AletheProofAudit,
  options: { hasRareFile?: boolean } = {},
): { ok: boolean; holeFree: boolean; verdict: "valid" | "holey" | "invalid" | "error"; detail: string } {
  const rawOutLines = stdout.split(/\r?\n/);
  let lastLine = "";
  for (let i = 0; i < rawOutLines.length; i++) {
    const t = (rawOutLines[i] ?? "").trim();
    if (t.length > 0) lastLine = t;
  }
  const rawErrLines = stderr.split(/\r?\n/);
  let errLine = "";
  for (let i = 0; i < rawErrLines.length; i++) {
    const t = (rawErrLines[i] ?? "").trim();
    if (t.includes("error:") || t.includes("note:")) {
      errLine = t;
      break;
    }
  }

  if (!audit.parseOk) {
    return {
      ok: false,
      holeFree: false,
      verdict: "invalid",
      detail: "Alethe proof failed structural S-expression or anchor balance validation",
    };
  }
  if (audit.stepCount === 0 || !audit.derivesEmptyClause) {
    return {
      ok: false,
      holeFree: false,
      verdict: "invalid",
      detail: "Alethe proof has no steps or does not derive top-level empty clause (cl)",
    };
  }
  if (audit.unsupportedRules.length > 0) {
    return {
      ok: false,
      holeFree: false,
      verdict: "invalid",
      detail: `Alethe proof uses unsupported rule(s): ${audit.unsupportedRules.join(", ")}`,
    };
  }
  if (audit.holeCount > 0 || audit.trustCount > 0) {
    if (lastLine === "invalid" || (exitStatus !== 0 && lastLine !== "holey")) {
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
      verdict: "holey",
      detail: `proof contains ${String(audit.holeCount)} hole(s) and ${String(audit.trustCount)} trust step(s)`,
    };
  }
  if (audit.rareRewriteCount > 0 && options.hasRareFile === false) {
    return {
      ok: false,
      holeFree: false,
      verdict: "invalid",
      detail: `Alethe proof uses ${String(audit.rareRewriteCount)} rare_rewrite step(s) without --rare-file`,
    };
  }

  if (lastLine === "valid" && exitStatus === 0) {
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

function safeRealpathLocal(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
}

function isInsideDirLocal(target: string, dir: string, isWin: boolean): boolean {
  const norm = (s: string): string => {
    const out = isWin ? s.toLowerCase().replace(/\//g, "\\") : s;
    const sep = isWin ? "\\" : "/";
    return out.length > 1 && out.endsWith(sep) ? out.slice(0, -1) : out;
  };
  const t = norm(target);
  const d = norm(dir);
  const sep = isWin ? "\\" : "/";
  return t === d || t.startsWith(d + sep);
}

/**
 * Resolves `carcara` to an absolute executable path strictly outside `cwd` and
 * `ZERO_MCP_WORKSPACE_DIR`. When `requireTrusted` is true (or `expectedSha256` is supplied),
 * verifies regular-file permissions and exact SHA-256 digest via `hashBinaryFileSha256`.
 */
export function resolveCarcaraExecutable(options: {
  carcaraPath?: string | null;
  carcaraSha256?: string | null;
  requireTrusted?: boolean;
} = {}): { ok: true; path: string; sha256: string | null } | { ok: false; message: string } {
  const isWin = process.platform === "win32";
  const cwdAbs = isWin ? process.cwd() : resolve(process.cwd());
  const cwdReal = safeRealpathLocal(cwdAbs);
  const exclRaw = process.env["ZERO_MCP_WORKSPACE_DIR"] ?? null;
  const exclAbs = exclRaw !== null && exclRaw.length > 0 ? (isWin ? exclRaw : resolve(exclRaw)) : null;
  const exclReal = exclAbs !== null ? safeRealpathLocal(exclAbs) : null;

  const expectedDigest =
    options.carcaraSha256 !== undefined && options.carcaraSha256 !== null && options.carcaraSha256.trim().length > 0
      ? normalizeSha256Expectation(options.carcaraSha256)
      : null;
  if (
    options.carcaraSha256 !== undefined &&
    options.carcaraSha256 !== null &&
    options.carcaraSha256.trim().length > 0 &&
    expectedDigest === null
  ) {
    return { ok: false, message: "carcaraSha256 must be a 64-hex SHA-256 digest" };
  }

  if (options.requireTrusted === true && (options.carcaraPath === undefined || options.carcaraPath === null || expectedDigest === null)) {
    return { ok: false, message: "carcara binary path and SHA-256 pin are required under requireTrusted" };
  }

  if (options.carcaraPath !== undefined && options.carcaraPath !== null && options.carcaraPath.length > 0) {
    const abs = isAbsolute(options.carcaraPath) ? options.carcaraPath : resolve(options.carcaraPath);
    const real = safeRealpathLocal(abs);
    if (options.requireTrusted === true) {
      if (
        isInsideDirLocal(abs, cwdAbs, isWin) ||
        isInsideDirLocal(real, cwdReal, isWin) ||
        (exclAbs !== null && exclReal !== null && (isInsideDirLocal(abs, exclAbs, isWin) || isInsideDirLocal(real, exclReal, isWin)))
      ) {
        return { ok: false, message: "refusing pinned carcara binary inside workspace directory: " + abs };
      }
    }
    if (expectedDigest !== null || options.requireTrusted === true) {
      const hashed = hashBinaryFileSha256(abs);
      if (hashed.ok === false) return { ok: false, message: hashed.message };
      if (options.requireTrusted === true && !hashed.safeMode) {
        return { ok: false, message: "refusing group/world-writable carcara binary: " + abs };
      }
      if (expectedDigest !== null && hashed.sha256 !== expectedDigest) {
        return { ok: false, message: "carcara binary SHA-256 mismatch against expected pin" };
      }
      return { ok: true, path: abs, sha256: hashed.sha256 };
    }
    try {
      if (!statSync(abs).isFile()) {
        return { ok: false, message: "carcara path is not a regular file: " + abs };
      }
    } catch {
      return { ok: false, message: "carcara binary not found at: " + abs };
    }
    return { ok: true, path: abs, sha256: null };
  }

  const pathEnv = process.env["PATH"] ?? process.env["Path"] ?? "";
  if (pathEnv.length === 0) {
    return { ok: false, message: "carcara is not installed on PATH" };
  }
  const sep = isWin ? ";" : ":";
  const fileName = isWin ? "carcara.exe" : "carcara";
  const entries = pathEnv.split(sep);
  for (let i = 0; i < entries.length; i++) {
    let dir = (entries[i] as string).trim();
    if (isWin && dir.startsWith('"') && dir.endsWith('"') && dir.length >= 2) {
      dir = dir.slice(1, dir.length - 1).trim();
    }
    if (dir.length === 0 || !isAbsolute(dir)) continue;
    const dirReal = safeRealpathLocal(dir);
    if (isInsideDirLocal(dir, cwdAbs, isWin) || isInsideDirLocal(dirReal, cwdReal, isWin)) continue;
    if (exclAbs !== null && exclReal !== null && (isInsideDirLocal(dir, exclAbs, isWin) || isInsideDirLocal(dirReal, exclReal, isWin))) {
      continue;
    }
    const candidate = join(dir, fileName);
    let isFile = false;
    try {
      isFile = statSync(candidate).isFile();
    } catch {
      continue;
    }
    if (!isFile) continue;
    if (expectedDigest !== null) {
      const hashed = hashBinaryFileSha256(candidate);
      if (hashed.ok === false) {
        return { ok: false, message: hashed.message };
      }
      if (hashed.sha256 !== expectedDigest) {
        return { ok: false, message: "carcara binary SHA-256 mismatch against expected pin" };
      }
      return { ok: true, path: candidate, sha256: hashed.sha256 };
    }
    return { ok: true, path: candidate, sha256: null };
  }
  return { ok: false, message: "carcara is not installed on PATH" };
}

/**
 * Checks whether `cvc5` and `carcara` are available from safe PATH entries and prints their version lines.
 */
export function probeCvc5AndCarcara(): {
  cvc5: string | null;
  carcara: string | null;
} {
  const cvc5Bin = resolveSolverExecutable("cvc5");
  const carRes = resolveCarcaraExecutable();
  let cvc5Ver: string | null = null;
  if (cvc5Bin !== null) {
    const c = spawnSync(cvc5Bin, ["--version"], { encoding: "utf8", timeout: 5000, env: solverSpawnEnv() });
    if (!c.error && c.status === 0) {
      cvc5Ver = (c.stdout ?? "").trim().split(/\r?\n/)[0] ?? null;
    }
  }
  let carcaraVer: string | null = null;
  if (carRes.ok) {
    const k = spawnSync(carRes.path, ["--version"], { encoding: "utf8", timeout: 5000, env: solverSpawnEnv() });
    if (!k.error && k.status === 0) {
      carcaraVer = (k.stdout ?? "").trim().split(/\r?\n/)[0] ?? null;
    }
  }
  return { cvc5: cvc5Ver, carcara: carcaraVer };
}

function buildModelQueryFromOriginalVc(smt2: string, declaredLogic: string | null, hasQuantOrArith: boolean): string {
  const parsed = parseSmtScript(smt2);
  if (parsed.ok === false) return smt2;
  const lines: string[] = [];
  if (declaredLogic === null) {
    lines.push(`(set-logic ${hasQuantOrArith ? "ALL" : "QF_AUFBV"})`);
  }
  let addedProduceModels = false;
  for (let i = 0; i < parsed.forms.length; i++) {
    const cmd = parsed.forms[i]!;
    if (cmd.kind === "list" && cmd.items.length > 0 && cmd.items[0]!.kind === "atom") {
      const head = cmd.items[0]!.text;
      if (head === "check-sat" || head === "exit") continue;
      if (
        head === "set-option" &&
        cmd.items.length === 3 &&
        cmd.items[1]!.kind === "atom" &&
        cmd.items[1]!.text === ":produce-models"
      ) {
        lines.push("(set-option :produce-models true)");
        addedProduceModels = true;
        continue;
      }
    }
    lines.push(formatReductionSExpr(cmd));
  }
  if (!addedProduceModels) {
    lines.splice(declaredLogic === null ? 1 : 0, 0, "(set-option :produce-models true)");
  }
  lines.push("(check-sat)");
  lines.push("(get-model)");
  return lines.join("\n") + "\n";
}

/**
 * Runs `cvc5` to generate an Alethe proof and verifies it independently with `carcara`,
 * bound to the exact original non-FP VC (supporting quantifier-free and quantified BV/AUF/AUFLIA).
 *
 * Fails closed on FloatingPoint VCs, malformed scripts, any `:rule hole` / `:rule trust*` /
 * unsupported rule, `rare_rewrite` without `--rare-file`, proof-to-VC assumption mismatch,
 * timeout, or missing model.
 */
export function runCvc5CarcaraCheck(smt2: string, options: Cvc5CarcaraOptions = {}): Cvc5CarcaraResult {
  const granularity: AletheGranularity = options.granularity ?? "theory-rewrite";
  const timeoutMs = clampTimeout(options.timeoutMs);
  const seed = normalizeSolverSeed(options.seed ?? DEFAULT_SOLVER_SEED);
  const expectedStatus: "unsat" | "sat" = options.expectedStatus ?? "unsat";
  const hasRareFile =
    options.rareFile !== undefined && options.rareFile !== null && options.rareFile.length > 0;
  const rlimit =
    options.rlimit !== undefined && options.rlimit !== null && Number.isFinite(options.rlimit) && options.rlimit > 0
      ? Math.floor(options.rlimit)
      : null;

  const classified = classifyIndependentCheckVc(smt2);
  if (classified.ok === false) {
    return {
      ok: false,
      holeFree: false,
      cvc5Status: "error",
      carcaraVerdict: "not_run",
      solveMs: 0,
      checkMs: 0,
      proofBytes: 0,
      audit: null,
      detail: classified.message,
      fragment: null,
      vcSha256: classified.vcSha256,
      problemSha256: classified.vcSha256,
      proofSha256: null,
      bindingVerified: false,
    };
  }

  if (!classified.cvc5CarcaraEligible) {
    return {
      ok: false,
      holeFree: false,
      cvc5Status: "unsupported",
      carcaraVerdict: "not_run",
      solveMs: 0,
      checkMs: 0,
      proofBytes: 0,
      audit: null,
      detail: classified.ineligibleReason ?? "VC is unsupported for cvc5 Alethe + Carcara replay",
      fragment: classified.fragment,
      vcSha256: classified.vcSha256,
      problemSha256: classified.vcSha256,
      proofSha256: null,
      bindingVerified: false,
    };
  }

  const problem =
    classified.declaredLogic !== null
      ? smt2
      : `(set-logic ${classified.hasQuantifiers || classified.hasArithmetic ? "ALL" : "QF_AUFBV"})\n${smt2}`;
  const problemSha256 = sha256Prefixed(problem);

  // Resolve cvc5 executable safely (and enforce evaluator pins under requireTrusted / deployed-execution).
  let cvc5Bin: string | null = null;
  if (options.cvc5Path !== undefined && options.cvc5Path !== null && options.cvc5Path.length > 0) {
    if (options.requireTrusted === true) {
      cvc5Bin = resolveSolverExecutable("cvc5", { requireTrusted: true });
    } else {
      const abs = isAbsolute(options.cvc5Path) ? options.cvc5Path : resolve(options.cvc5Path);
      try {
        if (statSync(abs).isFile()) cvc5Bin = abs;
      } catch {
        cvc5Bin = null;
      }
    }
  } else {
    cvc5Bin = resolveSolverExecutable("cvc5", { requireTrusted: options.requireTrusted === true });
  }
  if (cvc5Bin === null) {
    return {
      ok: false,
      holeFree: false,
      cvc5Status: "unavailable",
      carcaraVerdict: "not_run",
      solveMs: 0,
      checkMs: 0,
      proofBytes: 0,
      audit: null,
      detail:
        options.requireTrusted === true
          ? "no attested/pinned cvc5 binary available under requireTrusted"
          : "cvc5 is not installed on PATH",
      fragment: classified.fragment,
      vcSha256: classified.vcSha256,
      problemSha256,
      proofSha256: null,
      bindingVerified: false,
      cvc5BinaryPath: null,
    };
  }

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-cvc5-carcara-"));
  try {
    const smtPath = join(tmpDir, "vc.smt2");
    const prfPath = join(tmpDir, "vc.alethe");

    // Expected SAT path (e.g., non-vacuity check): requires a valid model, failing closed on missing model.
    if (expectedStatus === "sat") {
      const modelProblem = buildModelQueryFromOriginalVc(
        smt2,
        classified.declaredLogic,
        classified.hasQuantifiers || classified.hasArithmetic,
      );
      const modelProblemSha = sha256Prefixed(modelProblem);
      writeFileSync(smtPath, modelProblem, "utf8");
      const modelArgs: string[] = [
        "--lang=smt2",
        `--tlimit=${String(timeoutMs)}`,
        `--seed=${String(seed)}`,
        "--produce-models",
      ];
      if (rlimit !== null) modelArgs.push(`--rlimit=${String(rlimit)}`);
      if (classified.hasQuantifiers) modelArgs.push("--mbqi");
      modelArgs.push(smtPath);

      const t0 = Date.now();
      const cvc = spawnSync(cvc5Bin, modelArgs, {
        encoding: "utf8",
        timeout: timeoutMs + 2000,
        maxBuffer: 16 * 1024 * 1024,
        env: solverSpawnEnv(),
      });
      const solveMs = Date.now() - t0;

      if (cvc.error !== undefined) {
        const msg = String(cvc.error.message ?? cvc.error);
        const st: Cvc5CarcaraResult["cvc5Status"] = msg.includes("ENOENT")
          ? "unavailable"
          : msg.includes("ETIMEDOUT")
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
          detail: st === "timeout" ? `cvc5 timed out after ${String(timeoutMs)} ms` : msg,
          fragment: classified.fragment,
          vcSha256: classified.vcSha256,
          problemSha256: modelProblemSha,
          proofSha256: null,
          bindingVerified: false,
          modelVerified: false,
          modelSmt2: null,
          cvc5BinaryPath: cvc5Bin,
        };
      }

      const out = cvc.stdout ?? "";
      const stderr = cvc.stderr ?? "";
      const nl = out.indexOf("\n");
      const firstLine = (nl >= 0 ? out.slice(0, nl) : out).trim();
      const isTimeout =
        stderr.includes("timeout") || stderr.includes("interrupted") || stderr.includes("rlimit") || cvc.signal !== null;
      if (cvc.signal !== null || cvc.status !== 0) {
        const st: Cvc5CarcaraResult["cvc5Status"] = isTimeout ? "timeout" : "error";
        const errFirst = stderr.trim().split(/\r?\n/)[0] ?? "";
        const errDetail =
          cvc.signal !== null
            ? `cvc5 terminated by signal ${cvc.signal}`
            : errFirst.length > 0
              ? errFirst
              : `cvc5 exited with status ${String(cvc.status)}`;
        return {
          ok: false,
          holeFree: false,
          cvc5Status: st,
          carcaraVerdict: "not_run",
          solveMs,
          checkMs: 0,
          proofBytes: 0,
          audit: null,
          detail: errDetail,
          fragment: classified.fragment,
          vcSha256: classified.vcSha256,
          problemSha256: modelProblemSha,
          proofSha256: null,
          bindingVerified: false,
          modelVerified: false,
          modelSmt2: null,
          cvc5BinaryPath: cvc5Bin,
        };
      }
      if (firstLine !== "sat") {
        const st: Cvc5CarcaraResult["cvc5Status"] =
          firstLine === "unsat"
            ? "unsat"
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
          fragment: classified.fragment,
          vcSha256: classified.vcSha256,
          problemSha256: modelProblemSha,
          proofSha256: null,
          bindingVerified: false,
          modelVerified: false,
          modelSmt2: null,
          cvc5BinaryPath: cvc5Bin,
        };
      }

      const parsedModel = parseCvc5ModelOutput(out, classified.declaredConstCount > 0);
      if (parsedModel.ok === false) {
        return {
          ok: false,
          holeFree: false,
          cvc5Status: "sat",
          carcaraVerdict: "not_run",
          solveMs,
          checkMs: 0,
          proofBytes: 0,
          audit: null,
          detail: parsedModel.message,
          fragment: classified.fragment,
          vcSha256: classified.vcSha256,
          problemSha256: modelProblemSha,
          proofSha256: null,
          bindingVerified: true,
          modelVerified: false,
          modelSmt2: null,
          cvc5BinaryPath: cvc5Bin,
        };
      }
      return {
        ok: true,
        holeFree: true,
        cvc5Status: "sat",
        carcaraVerdict: "not_run",
        solveMs,
        checkMs: 0,
        proofBytes: 0,
        audit: null,
        detail: `sat with verified model (${String(parsedModel.definitionCount)} definition(s))`,
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256: modelProblemSha,
        proofSha256: null,
        bindingVerified: true,
        modelVerified: true,
        modelSmt2: parsedModel.modelSmt2,
        cvc5BinaryPath: cvc5Bin,
      };
    }

    // Expected UNSAT path: bound Alethe proof generation + structural binding + Carcara verification.
    writeFileSync(smtPath, problem, "utf8");

    const cvcArgs: string[] = [
      "--lang=smt2",
      `--tlimit=${String(timeoutMs)}`,
      `--seed=${String(seed)}`,
      "--dump-proofs",
      "--proof-format-mode=alethe",
      "--proof-alethe-res-pivots",
      `--proof-granularity=${granularity}`,
    ];
    if (rlimit !== null) {
      cvcArgs.push(`--rlimit=${String(rlimit)}`);
    }
    if (classified.hasQuantifiers) {
      cvcArgs.push("--mbqi");
      cvcArgs.push("--proof-alethe-define-skolems");
    }
    cvcArgs.push(smtPath);

    const t0 = Date.now();
    const cvc = spawnSync(cvc5Bin, cvcArgs, {
      encoding: "utf8",
      timeout: timeoutMs + 2000,
      maxBuffer: 64 * 1024 * 1024,
      env: solverSpawnEnv(),
    });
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
          fragment: classified.fragment,
          vcSha256: classified.vcSha256,
          problemSha256,
          proofSha256: null,
          bindingVerified: false,
          cvc5BinaryPath: cvc5Bin,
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
          fragment: classified.fragment,
          vcSha256: classified.vcSha256,
          problemSha256,
          proofSha256: null,
          bindingVerified: false,
          cvc5BinaryPath: cvc5Bin,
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
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256,
        proofSha256: null,
        bindingVerified: false,
        cvc5BinaryPath: cvc5Bin,
      };
    }

    const out = cvc.stdout ?? "";
    const stderr = cvc.stderr ?? "";
    const nl = out.indexOf("\n");
    const firstLine = (nl >= 0 ? out.slice(0, nl) : out).trim();

    if (firstLine !== "unsat") {
      const isTimeout =
        stderr.includes("timeout") || stderr.includes("interrupted") || stderr.includes("rlimit") || cvc.signal !== null;
      const st: Cvc5CarcaraResult["cvc5Status"] =
        firstLine === "sat"
          ? "sat"
          : firstLine === "unknown"
            ? "unknown"
            : isTimeout
              ? "timeout"
              : "error";

      let modelVerified: boolean | undefined = undefined;
      let modelSmt2: string | null | undefined = undefined;
      let detail =
        firstLine.length > 0 ? firstLine : (stderr.trim().split(/\r?\n/)[0] ?? `cvc5 exit ${String(cvc.status)}`);

      if (st === "sat" && options.requireModelOnSat === true) {
        const satCheck = runCvc5CarcaraCheck(smt2, {
          ...options,
          expectedStatus: "sat",
          requireModelOnSat: false,
        });
        modelVerified = satCheck.modelVerified === true;
        modelSmt2 = satCheck.modelSmt2 ?? null;
        detail = modelVerified ? "sat (counterexample model verified)" : `sat (missing model: ${satCheck.detail})`;
      }

      return {
        ok: false,
        holeFree: false,
        cvc5Status: st,
        carcaraVerdict: "not_run",
        solveMs,
        checkMs: 0,
        proofBytes: 0,
        audit: null,
        detail,
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256,
        proofSha256: null,
        bindingVerified: false,
        ...(modelVerified !== undefined ? { modelVerified } : {}),
        ...(modelSmt2 !== undefined ? { modelSmt2 } : {}),
        cvc5BinaryPath: cvc5Bin,
      };
    }

    if (cvc.signal !== null || cvc.status !== 0) {
      const isTimeout =
        stderr.includes("timeout") || stderr.includes("interrupted") || stderr.includes("rlimit") || cvc.signal !== null;
      const errFirst = stderr.trim().split(/\r?\n/)[0] ?? "";
      const errDetail =
        cvc.signal !== null
          ? `cvc5 terminated by signal ${cvc.signal}`
          : errFirst.length > 0
            ? errFirst
            : `cvc5 exited with status ${String(cvc.status)}`;
      return {
        ok: false,
        holeFree: false,
        cvc5Status: isTimeout ? "timeout" : "error",
        carcaraVerdict: "not_run",
        solveMs,
        checkMs: 0,
        proofBytes: 0,
        audit: null,
        detail: errDetail,
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256,
        proofSha256: null,
        bindingVerified: false,
        cvc5BinaryPath: cvc5Bin,
      };
    }

    const proofText = nl >= 0 ? out.slice(nl + 1) : "";
    if (proofText.trim().length === 0) {
      return {
        ok: false,
        holeFree: false,
        cvc5Status: "unsat",
        carcaraVerdict: "invalid",
        solveMs,
        checkMs: 0,
        proofBytes: 0,
        audit: null,
        detail: "cvc5 returned unsat with empty Alethe proof",
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256,
        proofSha256: null,
        bindingVerified: false,
        cvc5BinaryPath: cvc5Bin,
      };
    }

    const proofSha256 = sha256Prefixed(proofText);
    const audit = inspectAletheProof(proofText);
    const binding = verifyAletheProofBinding(smt2, proofText);
    if (binding.ok === false) {
      return {
        ok: false,
        holeFree: false,
        cvc5Status: "unsat",
        carcaraVerdict: "invalid",
        solveMs,
        checkMs: 0,
        proofBytes: proofText.length,
        audit,
        detail: `proof-to-VC binding failed: ${binding.message}`,
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256,
        proofSha256,
        bindingVerified: false,
        cvc5BinaryPath: cvc5Bin,
      };
    }

    const carRes = resolveCarcaraExecutable({
      carcaraPath: options.carcaraPath,
      carcaraSha256: options.carcaraSha256,
      requireTrusted: options.requireTrusted,
    });
    if (carRes.ok === false) {
      return {
        ok: false,
        holeFree: false,
        cvc5Status: "unsat",
        carcaraVerdict: "unavailable",
        solveMs,
        checkMs: 0,
        proofBytes: proofText.length,
        audit,
        detail: carRes.message,
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256,
        proofSha256,
        bindingVerified: true,
        cvc5BinaryPath: cvc5Bin,
        carcaraBinaryPath: null,
      };
    }

    writeFileSync(prfPath, proofText, "utf8");

    const carcaraArgs: string[] = ["check"];
    if (hasRareFile) {
      carcaraArgs.push("--rare-file", options.rareFile as string);
    }
    carcaraArgs.push(prfPath, smtPath);

    const t1 = Date.now();
    const car = spawnSync(carRes.path, carcaraArgs, {
      encoding: "utf8",
      timeout: timeoutMs + 2000,
      maxBuffer: 16 * 1024 * 1024,
      env: solverSpawnEnv(),
    });
    const checkMs = Date.now() - t1;

    if (car.error !== undefined) {
      const msg = String(car.error.message ?? car.error);
      const verdict: Cvc5CarcaraResult["carcaraVerdict"] = msg.includes("ENOENT")
        ? "unavailable"
        : msg.includes("ETIMEDOUT")
          ? "timeout"
          : "error";
      return {
        ok: false,
        holeFree: false,
        cvc5Status: "unsat",
        carcaraVerdict: verdict,
        solveMs,
        checkMs,
        proofBytes: proofText.length,
        audit,
        detail:
          verdict === "unavailable"
            ? "carcara is not installed on PATH"
            : verdict === "timeout"
              ? `carcara timed out after ${String(timeoutMs)} ms`
              : msg,
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256,
        proofSha256,
        bindingVerified: true,
        cvc5BinaryPath: cvc5Bin,
        carcaraBinaryPath: carRes.path,
      };
    }

    if (car.signal !== null) {
      return {
        ok: false,
        holeFree: false,
        cvc5Status: "unsat",
        carcaraVerdict: "timeout",
        solveMs,
        checkMs,
        proofBytes: proofText.length,
        audit,
        detail: `carcara terminated by signal ${car.signal}`,
        fragment: classified.fragment,
        vcSha256: classified.vcSha256,
        problemSha256,
        proofSha256,
        bindingVerified: true,
        cvc5BinaryPath: cvc5Bin,
        carcaraBinaryPath: carRes.path,
      };
    }

    const evaluated = evaluateCarcaraOutput(car.status, car.stdout ?? "", car.stderr ?? "", audit, {
      hasRareFile,
    });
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
      fragment: classified.fragment,
      vcSha256: classified.vcSha256,
      problemSha256,
      proofSha256,
      bindingVerified: true,
      cvc5BinaryPath: cvc5Bin,
      carcaraBinaryPath: carRes.path,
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
