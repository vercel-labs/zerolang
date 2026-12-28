/**
 * Fixed-denominator SMT-LIB VC bottleneck classifier and census aggregator (`P1.1` / `A2-14`, `FB2-11`, `FB2-02`).
 *
 * Classifies every `unsat`-expected verification condition into the empirical bottleneck classes
 * tracked by the Phase-1 proof-certificate gate:
 *   - `pure_qf_bv`: bit-vector only, no arrays, no quantifiers, no LIA fast path, no FP.
 *   - `arrays_read_over_write`: uses `(Array ...)`, `select`, or `store`.
 *   - `quantified_hypotheses`: uses `forall` or `exists` (requires ground instance list).
 *   - `bv_to_lia_fastpath`: uses `Int` / `lia-translate` arithmetic (must re-solve in BV or carry LIA cert).
 *   - `floating_point`: uses `FloatingPoint` / `fp.*` (capped at `solver_crosschecked` per `FB2-02`).
 *
 * Also flags rewriter-closed goals and enforces that certified paths disable proof caching (`A2-14`).
 */

export type VcBottleneckClass =
  | "pure_qf_bv"
  | "arrays_read_over_write"
  | "quantified_hypotheses"
  | "bv_to_lia_fastpath"
  | "floating_point";

export type VcAssuranceCap = "mechanized_certified" | "solver_crosschecked" | "blocked";

export type VcClassification = {
  readonly vc_name: string;
  readonly classes: readonly VcBottleneckClass[];
  readonly primary_class: VcBottleneckClass;
  readonly uses_arrays: boolean;
  readonly uses_quantifiers: boolean;
  readonly uses_lia: boolean;
  readonly uses_fp: boolean;
  readonly rewriter_closed: boolean;
  readonly max_assurance_cap: VcAssuranceCap;
  readonly blocking_reasons: readonly string[];
};

export type VcClassInput = {
  readonly vc_name: string;
  readonly smt2: string;
  readonly rewriter_closed?: boolean;
  readonly cache_hit?: boolean;
  readonly used_lia_translate?: boolean;
};

export type VcCensusSummary = {
  readonly total_vcs: number;
  readonly counts: Readonly<Record<VcBottleneckClass, number>>;
  readonly rewriter_closed_count: number;
  readonly cache_blocked_count: number;
  readonly fp_capped_count: number;
  readonly certified_eligible_count: number;
  readonly items: readonly VcClassification[];
};

function tokenizeSmtAtoms(smt2: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < smt2.length) {
    const ch = smt2[i]!;
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "(" || ch === ")") {
      i += 1;
      continue;
    }
    if (ch === ";") {
      while (i < smt2.length && smt2[i] !== "\n") i += 1;
      continue;
    }
    if (ch === '"') {
      i += 1;
      while (i < smt2.length) {
        if (smt2[i] === '"' && smt2[i + 1] === '"') {
          i += 2;
        } else if (smt2[i] === '"') {
          i += 1;
          break;
        } else {
          i += 1;
        }
      }
      continue;
    }
    if (ch === "|") {
      // Preserve inner text of SMT-LIB quoted symbols (e.g. `|Int|` -> `"Int"`, `|Float32|` -> `"Float32"`)
      // while treating any internal `;`, spaces, or parens as part of the single symbol atom.
      const start = i + 1;
      i = start;
      while (i < smt2.length && smt2[i] !== "|") {
        i += 1;
      }
      const sym = smt2.slice(start, i);
      if (sym.length > 0) out.push(sym);
      if (i < smt2.length && smt2[i] === "|") {
        i += 1;
      }
      continue;
    }
    const start = i;
    while (i < smt2.length) {
      const c = smt2[i]!;
      if (
        c === " " ||
        c === "\t" ||
        c === "\n" ||
        c === "\r" ||
        c === "(" ||
        c === ")" ||
        c === ";" ||
        c === '"' ||
        c === "|"
      ) {
        break;
      }
      i += 1;
    }
    if (i > start) out.push(smt2.slice(start, i));
  }
  return out;
}

const FP_ATOMS = new Set([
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
  "to_fp",
  "to_fp_unsigned",
  "QF_FP",
  "QF_BVFP",
  "QF_ABVFP",
]);

const ARRAY_ATOMS = new Set([
  "Array",
  "select",
  "store",
  "QF_ABV",
  "QF_AUFBV",
  "AUFBV",
  "ABV",
]);

const LIA_ATOMS = new Set([
  "Int",
  "QF_LIA",
  "LIA",
  "QF_ALIA",
  "ALIA",
  "to_int",
  "int2bv",
  "bv2nat",
]);

export function classifySmtVc(input: VcClassInput): VcClassification {
  const tokens = tokenizeSmtAtoms(input.smt2);

  let usesArrays = false;
  let usesQuantifiers = false;
  let usesLia = input.used_lia_translate === true;
  let usesFp = false;

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (tok === "forall" || tok === "exists") {
      usesQuantifiers = true;
    }
    if (ARRAY_ATOMS.has(tok)) {
      usesArrays = true;
    }
    if (LIA_ATOMS.has(tok)) {
      usesLia = true;
    }
    if (
      FP_ATOMS.has(tok) ||
      tok.startsWith("fp.") ||
      (tok.startsWith("QF_") && tok.includes("FP"))
    ) {
      usesFp = true;
    }
  }

  const classes: VcBottleneckClass[] = [];
  if (usesFp) classes.push("floating_point");
  if (usesQuantifiers) classes.push("quantified_hypotheses");
  if (usesLia) classes.push("bv_to_lia_fastpath");
  if (usesArrays) classes.push("arrays_read_over_write");
  if (classes.length === 0) classes.push("pure_qf_bv");

  const rewriterClosed = input.rewriter_closed === true;
  const blockingReasons: string[] = [];
  if (input.cache_hit === true) {
    blockingReasons.push("cache-hit-disallowed-on-certified-path");
  }
  if (rewriterClosed) {
    blockingReasons.push("rewriter-closed-requires-explicit-rewrite-certificate");
  }
  if (usesLia) {
    blockingReasons.push("lia-translate-requires-bv-resolve-or-lia-certificate");
  }
  if (usesQuantifiers) {
    blockingReasons.push("quantified-hypotheses-require-verified-ground-instances");
  }

  let cap: VcAssuranceCap;
  if (input.cache_hit === true) {
    cap = "blocked";
  } else if (usesFp) {
    // Per FB2-02: floating-point VCs are capped at solver_crosschecked until a verified FP-to-BV encoder exists.
    cap = "solver_crosschecked";
    blockingReasons.push("floating-point-capped-at-solver-crosschecked");
  } else if (blockingReasons.length > 0) {
    cap = "solver_crosschecked";
  } else {
    cap = "mechanized_certified";
  }

  return {
    vc_name: input.vc_name,
    classes,
    primary_class: classes[0]!,
    uses_arrays: usesArrays,
    uses_quantifiers: usesQuantifiers,
    uses_lia: usesLia,
    uses_fp: usesFp,
    rewriter_closed: rewriterClosed,
    max_assurance_cap: cap,
    blocking_reasons: blockingReasons,
  };
}

export function buildVcCensus(inputs: readonly VcClassInput[]): VcCensusSummary {
  const counts: Record<VcBottleneckClass, number> = {
    pure_qf_bv: 0,
    arrays_read_over_write: 0,
    quantified_hypotheses: 0,
    bv_to_lia_fastpath: 0,
    floating_point: 0,
  };
  let rewriterClosedCount = 0;
  let cacheBlockedCount = 0;
  let fpCappedCount = 0;
  let certifiedEligibleCount = 0;

  const items: VcClassification[] = [];
  for (let i = 0; i < inputs.length; i++) {
    const cls = classifySmtVc(inputs[i]!);
    items.push(cls);
    for (let j = 0; j < cls.classes.length; j++) {
      counts[cls.classes[j]!] += 1;
    }
    if (cls.rewriter_closed) rewriterClosedCount += 1;
    if (cls.max_assurance_cap === "blocked") cacheBlockedCount += 1;
    if (cls.uses_fp) fpCappedCount += 1;
    if (cls.max_assurance_cap === "mechanized_certified") certifiedEligibleCount += 1;
  }

  return {
    total_vcs: inputs.length,
    counts,
    rewriter_closed_count: rewriterClosedCount,
    cache_blocked_count: cacheBlockedCount,
    fp_capped_count: fpCappedCount,
    certified_eligible_count: certifiedEligibleCount,
    items,
  };
}
