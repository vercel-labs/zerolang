/**
 * Canonical DIMACS CNF serializer, full-consumption strict parser, and standalone
 * propositional LRAT (RUP) proof verifier (`A2-12`).
 *
 * Security invariants:
 * - Round-trip invariant: `parseDimacsCnf(serializeDimacsCnf(C)) === C` with full
 *   input consumption (zero trailing garbage, exact header variable & clause counts).
 * - Rejects truncated DIMACS, malformed headers, out-of-range literals (`|lit| > numVars`),
 *   and non-zero-terminated clauses.
 * - `verifyLratProof(cnf, lratText, expectedCnfSha256?)` verifies every LRAT addition step
 *   strictly by Reverse Unit Propagation (RUP) over the declared active hint clause IDs,
 *   enforces deletion steps, and succeeds ONLY when the empty clause (`[]`) is derived.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

export type DimacsCnf = {
  readonly numVars: number;
  readonly clauses: readonly (readonly number[])[];
};

export type DimacsParseResult =
  | { readonly ok: true; readonly cnf: DimacsCnf; readonly sha256: string }
  | { readonly ok: false; readonly code: string; readonly message: string };

export type LratVerifyResult =
  | { readonly ok: true; readonly cnfSha256: string; readonly stepsChecked: number; readonly emptyClauseId: number }
  | { readonly ok: false; readonly code: string; readonly message: string };

export function computeDimacsCnfSha256(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Deterministically serializes a `DimacsCnf` to canonical DIMACS text.
 * Throws if `numVars` is invalid or any literal is `0`, non-integer, or `|lit| > numVars`.
 */
export function serializeDimacsCnf(cnf: DimacsCnf): string {
  if (!Number.isSafeInteger(cnf.numVars) || cnf.numVars < 0) {
    throw new RangeError(`invalid numVars ${String(cnf.numVars)}`);
  }
  const lines: string[] = [`p cnf ${String(cnf.numVars)} ${String(cnf.clauses.length)}`];
  for (let i = 0; i < cnf.clauses.length; i++) {
    const cl = cnf.clauses[i]!;
    const parts: string[] = [];
    for (let j = 0; j < cl.length; j++) {
      const lit = cl[j]!;
      if (!Number.isSafeInteger(lit) || lit === 0 || Math.abs(lit) > cnf.numVars) {
        throw new RangeError(`invalid DIMACS literal ${String(lit)} for numVars=${String(cnf.numVars)}`);
      }
      parts.push(String(lit));
    }
    parts.push("0");
    lines.push(parts.join(" "));
  }
  return lines.join("\n") + "\n";
}

/**
 * Strictly parses a DIMACS CNF string with full-consumption validation.
 * Rejects missing/duplicate headers, truncated clauses, clause count mismatches,
 * out-of-range literals, and any non-comment non-integer tokens.
 */
export function parseDimacsCnf(text: string): DimacsParseResult {
  const lines = text.split(/\r?\n/);
  let numVars = -1;
  let declaredClauses = -1;
  const clauses: number[][] = [];
  let curClause: number[] = [];
  let inClause = false;

  for (let li = 0; li < lines.length; li++) {
    const raw = lines[li]!.trim();
    if (raw.length === 0) continue;
    if (raw.startsWith("c")) {
      if (raw.length === 1 || raw[1] === " " || raw[1] === "\t") continue;
      return { ok: false, code: "dimacs-bad-comment", message: `malformed token on line ${String(li + 1)}` };
    }
    if (raw.startsWith("p")) {
      if (numVars >= 0) {
        return { ok: false, code: "dimacs-duplicate-header", message: `duplicate header on line ${String(li + 1)}` };
      }
      const m = /^p\s+cnf\s+(\d+)\s+(\d+)$/.exec(raw);
      if (m === null) {
        return { ok: false, code: "dimacs-bad-header", message: `invalid DIMACS header on line ${String(li + 1)}` };
      }
      numVars = Number.parseInt(m[1]!, 10);
      declaredClauses = Number.parseInt(m[2]!, 10);
      if (!Number.isSafeInteger(numVars) || !Number.isSafeInteger(declaredClauses)) {
        return { ok: false, code: "dimacs-bad-header", message: "header counts exceed safe integer range" };
      }
      continue;
    }
    if (numVars < 0) {
      return { ok: false, code: "dimacs-missing-header", message: `clause token before 'p cnf' header on line ${String(li + 1)}` };
    }
    const tokens = raw.split(/\s+/);
    for (let ti = 0; ti < tokens.length; ti++) {
      const tok = tokens[ti]!;
      if (!/^-?\d+$/.test(tok) || tok === "-0") {
        return { ok: false, code: "dimacs-bad-token", message: `unexpected token '${tok}' on line ${String(li + 1)}` };
      }
      const val = Number.parseInt(tok, 10);
      if (!Number.isSafeInteger(val)) {
        return { ok: false, code: "dimacs-bad-literal", message: `literal '${tok}' overflows safe integer` };
      }
      if (val === 0) {
        clauses.push(curClause);
        curClause = [];
        inClause = false;
      } else {
        if (Math.abs(val) > numVars) {
          return {
            ok: false,
            code: "dimacs-literal-out-of-range",
            message: `literal ${String(val)} exceeds declared numVars=${String(numVars)}`,
          };
        }
        curClause.push(val);
        inClause = true;
      }
    }
  }

  if (numVars < 0) {
    return { ok: false, code: "dimacs-missing-header", message: "missing 'p cnf' header" };
  }
  if (inClause) {
    return { ok: false, code: "dimacs-truncated-clause", message: "unterminated clause at end of DIMACS input" };
  }
  if (clauses.length !== declaredClauses) {
    return {
      ok: false,
      code: "dimacs-clause-count-mismatch",
      message: `header declared ${String(declaredClauses)} clauses, parsed ${String(clauses.length)}`,
    };
  }
  return {
    ok: true,
    cnf: { numVars, clauses },
    sha256: computeDimacsCnfSha256(text),
  };
}

/**
 * Verifies an LRAT RUP refutation proof against a DIMACS CNF string.
 * Optionally enforces an externally supplied `expectedCnfSha256` binding (`wrong-CNF` control).
 */
export function verifyLratProof(
  dimacsText: string,
  lratText: string,
  expectedCnfSha256?: string | null,
): LratVerifyResult {
  const parsed = parseDimacsCnf(dimacsText);
  if (!parsed.ok) {
    return { ok: false, code: parsed.code, message: parsed.message };
  }
  if (expectedCnfSha256 !== undefined && expectedCnfSha256 !== null && parsed.sha256 !== expectedCnfSha256) {
    return {
      ok: false,
      code: "lrat-cnf-digest-mismatch",
      message: `CNF digest mismatch: expected ${expectedCnfSha256}, got ${parsed.sha256}`,
    };
  }

  const db = new Map<number, readonly number[]>();
  for (let i = 0; i < parsed.cnf.clauses.length; i++) {
    db.set(i + 1, parsed.cnf.clauses[i]!);
  }
  let maxId = parsed.cnf.clauses.length;
  let stepsChecked = 0;
  let derivedEmptyId: number | null = null;

  const lines = lratText.split(/\r?\n/);
  for (let li = 0; li < lines.length; li++) {
    const raw = lines[li]!.trim();
    if (raw.length === 0) continue;
    if (raw.startsWith("c")) {
      if (raw.length === 1 || raw[1] === " " || raw[1] === "\t") continue;
      return { ok: false, code: "lrat-bad-comment", message: `malformed token on line ${String(li + 1)}` };
    }
    if (derivedEmptyId !== null) {
      return {
        ok: false,
        code: "lrat-trailing-tokens",
        message: `unexpected step on line ${String(li + 1)} after deriving empty clause`,
      };
    }
    const tokens = raw.split(/\s+/);
    if (tokens.length < 2 || !/^\d+$/.test(tokens[0]!)) {
      return { ok: false, code: "lrat-bad-step", message: `invalid LRAT step id on line ${String(li + 1)}` };
    }
    const stepId = Number.parseInt(tokens[0]!, 10);
    if (!Number.isSafeInteger(stepId) || stepId <= 0) {
      return { ok: false, code: "lrat-bad-step", message: `invalid LRAT step id '${tokens[0]!}'` };
    }

    if (tokens[1] === "d") {
      if (tokens[tokens.length - 1] !== "0") {
        return { ok: false, code: "lrat-truncated-step", message: `unterminated deletion on line ${String(li + 1)}` };
      }
      for (let ti = 2; ti < tokens.length - 1; ti++) {
        if (!/^\d+$/.test(tokens[ti]!)) {
          return { ok: false, code: "lrat-bad-delete-id", message: `invalid deletion id '${tokens[ti]!}'` };
        }
        const delId = Number.parseInt(tokens[ti]!, 10);
        if (!Number.isSafeInteger(delId) || delId <= 0) {
          return { ok: false, code: "lrat-bad-delete-id", message: `invalid deletion id '${tokens[ti]!}'` };
        }
        db.delete(delId);
      }
      stepsChecked += 1;
      continue;
    }

    if (stepId <= maxId) {
      return { ok: false, code: "lrat-non-monotonic-id", message: `step id ${String(stepId)} <= ${String(maxId)}` };
    }
    const firstZero = tokens.indexOf("0", 1);
    if (firstZero < 0 || tokens[tokens.length - 1] !== "0" || tokens.indexOf("0", firstZero + 1) !== tokens.length - 1) {
      return { ok: false, code: "lrat-malformed-addition", message: `malformed addition step on line ${String(li + 1)}` };
    }

    const newClause: number[] = [];
    const assignedFalse = new Set<number>();
    const assignedTrue = new Set<number>();
    for (let ti = 1; ti < firstZero; ti++) {
      const tok = tokens[ti]!;
      if (!/^-?\d+$/.test(tok) || tok === "-0") {
        return { ok: false, code: "lrat-bad-literal", message: `bad literal '${tok}'` };
      }
      const lit = Number.parseInt(tok, 10);
      if (!Number.isSafeInteger(lit) || lit === 0 || Math.abs(lit) > parsed.cnf.numVars) {
        return { ok: false, code: "lrat-literal-out-of-range", message: `literal ${String(lit)} out of range` };
      }
      if (assignedTrue.has(lit)) {
        return {
          ok: false,
          code: "lrat-tautological-clause",
          message: `tautological clause containing both ${String(lit)} and ${String(-lit)} at step ${String(stepId)}`,
        };
      }
      if (!assignedFalse.has(lit)) {
        newClause.push(lit);
        assignedFalse.add(lit);
        assignedTrue.add(-lit);
      }
    }

    const hints: number[] = [];
    for (let ti = firstZero + 1; ti < tokens.length - 1; ti++) {
      if (!/^\d+$/.test(tokens[ti]!)) {
        return { ok: false, code: "lrat-unsupported-hint", message: `unsupported or non-RUP hint '${tokens[ti]!}'` };
      }
      const hid = Number.parseInt(tokens[ti]!, 10);
      if (!Number.isSafeInteger(hid) || hid <= 0) {
        return { ok: false, code: "lrat-unsupported-hint", message: `invalid hint id '${tokens[ti]!}'` };
      }
      hints.push(hid);
    }

    let conflict = false;
    for (let hi = 0; hi < hints.length; hi++) {
      const cid = hints[hi]!;
      const hintClause = db.get(cid);
      if (hintClause === undefined) {
        return { ok: false, code: "lrat-missing-hint", message: `hint clause ${String(cid)} not active` };
      }
      let alreadyTrue = false;
      let unassignedCount = 0;
      let unitLit = 0;
      for (let j = 0; j < hintClause.length; j++) {
        const l = hintClause[j]!;
        if (assignedTrue.has(l)) {
          alreadyTrue = true;
          break;
        }
        if (!assignedFalse.has(l) && (unassignedCount === 0 || l !== unitLit)) {
          unassignedCount += 1;
          unitLit = l;
        }
      }
      if (alreadyTrue) continue;
      if (unassignedCount === 0) {
        conflict = true;
        break;
      }
      if (unassignedCount === 1) {
        assignedTrue.add(unitLit);
        assignedFalse.add(-unitLit);
      } else {
        return {
          ok: false,
          code: "lrat-hint-not-unit",
          message: `hint clause ${String(cid)} at step ${String(stepId)} has ${String(unassignedCount)} unassigned literals`,
        };
      }
    }

    if (!conflict) {
      return {
        ok: false,
        code: "lrat-rup-failed",
        message: `step ${String(stepId)} failed to derive RUP conflict`,
      };
    }

    db.set(stepId, newClause);
    maxId = stepId;
    stepsChecked += 1;
    if (newClause.length === 0) {
      derivedEmptyId = stepId;
    }
  }

  if (derivedEmptyId === null) {
    return { ok: false, code: "lrat-no-empty-clause", message: "LRAT proof ended without deriving empty clause" };
  }
  return {
    ok: true,
    cnfSha256: parsed.sha256,
    stepsChecked,
    emptyClauseId: derivedEmptyId,
  };
}
