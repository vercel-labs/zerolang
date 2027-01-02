/**
 * Per-architecture strong-specification executable-byte coverage census (`P4.1` / `A2-18`, `FB2-03`).
 *
 * Measures across all four target architectures (`x86_64`, `aarch64`, `wasm32`, `wasm64`):
 *   - Total catalog bundles and executable bytes (`code.hex` / `src/<arch>/*.hex`).
 *   - Bundles carrying a valid, non-vacuous `zerolang-spec-v1` specification (`ensures.length >= 1`,
 *     rejecting empty or trivially constant-true `ensures`).
 *   - Bundles carrying BOTH a non-vacuous `zerolang-spec-v1` specification AND an architecture-matching
 *     `proof/<arch>/proof.json` (`zerolang-proof-hints-v1`).
 *
 * Honesty invariant (`FB2-03`):
 *   `toPromotionArchCoverage` NEVER conflates `strong_spec_bytes` with `mechanized_certified_bytes`.
 *   Unless explicit compiled HOL4/CakeML verified byte counts are passed in
 *   `hol4VerifiedBytesByArch`, `mechanized_certified_bytes` is reported honestly as `0`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { asArr, asBool, asObj, asString, objGet, parseJson, type JsonValue } from "../catalog/json.ts";
import { resolveBundleFileOnDisk } from "../catalog/layout.ts";
import type { ArchByteCoverage } from "./profile-promotion.ts";
import { parseHexWithMap } from "./source-map.ts";

export type CoverageArch = ArchByteCoverage["arch"];

export const COVERAGE_ARCHES: readonly CoverageArch[] = ["x86_64", "aarch64", "wasm32", "wasm64"];

export type StrongSpecArchSummary = {
  readonly arch: CoverageArch;
  readonly total_bundles: number;
  readonly strong_spec_bundles: number;
  readonly strong_spec_with_proof_bundles: number;
  readonly vacuous_spec_bundles: number;
  readonly memory_coupled_bundles: number;
  readonly safety_only_bundles: number;
  readonly safety_only_read_blind_bundles: number;
  readonly safety_only_write_blind_bundles: number;
  readonly total_exec_bytes: number;
  readonly strong_spec_bytes: number;
  readonly strong_spec_with_proof_bytes: number;
  readonly strong_spec_byte_pct: number;
  readonly strong_spec_with_proof_byte_pct: number;
};

export type StrongSpecCatalogReport = {
  readonly schema: "zerolang-strong-spec-coverage-v1";
  readonly per_arch: readonly StrongSpecArchSummary[];
  readonly total_bundles: number;
  readonly total_exec_bytes: number;
  readonly strong_spec_bundles: number;
  readonly strong_spec_bytes: number;
  readonly strong_spec_with_proof_bundles: number;
  readonly strong_spec_with_proof_bytes: number;
  readonly report_sha256: string;
};

function canonicalExprKey(val: JsonValue | null): string {
  if (val === null || val.kind === "null") return "null";
  if (val.kind === "bool") return val.value ? "true" : "false";
  if (val.kind === "num") return String(val.value);
  if (val.kind === "str") return JSON.stringify(val.value);
  if (val.kind === "arr") {
    return "[" + val.items.map((item) => canonicalExprKey(item)).join(",") + "]";
  }
  const pairs: { readonly k: string; readonly v: JsonValue }[] = [];
  for (let i = 0; i < val.keys.length; i++) {
    pairs.push({ k: val.keys[i]!, v: val.values[i]! });
  }
  pairs.sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : 0));
  return "{" + pairs.map((p) => `${JSON.stringify(p.k)}:${canonicalExprKey(p.v)}`).join(",") + "}";
}

function evalConstBool(val: JsonValue, depth: number = 0): boolean | null {
  if (depth > 32) return null;
  const obj = asObj(val);
  if (obj === null) return null;
  const op = asString(objGet(obj, "op"));
  if (op === null) return null;
  if (op === "lit") {
    return asBool(objGet(obj, "v"));
  }
  if (op === "not") {
    const inner = objGet(obj, "a") ?? objGet(obj, "x") ?? objGet(obj, "arg");
    if (inner === null) return null;
    const b = evalConstBool(inner, depth + 1);
    return b === null ? null : !b;
  }
  if (op === "and") {
    const args = asArr(objGet(obj, "args"));
    if (args === null) {
      const a = objGet(obj, "a");
      const b = objGet(obj, "b");
      if (a === null || b === null) return null;
      const ba = evalConstBool(a, depth + 1);
      const bb = evalConstBool(b, depth + 1);
      if (ba === false || bb === false) return false;
      if (ba === true && bb === true) return true;
      return null;
    }
    let allTrue = true;
    for (let i = 0; i < args.length; i++) {
      const b = evalConstBool(args[i]!, depth + 1);
      if (b === false) return false;
      if (b !== true) allTrue = false;
    }
    return allTrue ? true : null;
  }
  if (op === "or") {
    const args = asArr(objGet(obj, "args"));
    if (args === null) {
      const a = objGet(obj, "a");
      const b = objGet(obj, "b");
      if (a === null || b === null) return null;
      const ba = evalConstBool(a, depth + 1);
      const bb = evalConstBool(b, depth + 1);
      if (ba === true || bb === true) return true;
      if (ba === false && bb === false) return false;
      return null;
    }
    let allFalse = true;
    for (let i = 0; i < args.length; i++) {
      const b = evalConstBool(args[i]!, depth + 1);
      if (b === true) return true;
      if (b !== false) allFalse = false;
    }
    return allFalse ? false : null;
  }
  if (op === "implies") {
    const a = objGet(obj, "a") ?? objGet(obj, "cond");
    const b = objGet(obj, "b") ?? objGet(obj, "then");
    if (a === null || b === null) return null;
    if (canonicalExprKey(a) === canonicalExprKey(b)) return true;
    const ba = evalConstBool(a, depth + 1);
    const bb = evalConstBool(b, depth + 1);
    if (ba === false || bb === true) return true;
    if (ba === true && bb === false) return false;
    return null;
  }
  if (op === "ite") {
    const c = objGet(obj, "cond");
    const t = objGet(obj, "then");
    const e = objGet(obj, "else");
    if (c === null || t === null || e === null) return null;
    const bc = evalConstBool(c, depth + 1);
    const bt = evalConstBool(t, depth + 1);
    const be = evalConstBool(e, depth + 1);
    if (bc === true) return bt;
    if (bc === false) return be;
    if (bt !== null && bt === be) return bt;
    return null;
  }
  if (op === "eq" || op === "le" || op === "ule" || op === "ge" || op === "uge") {
    const a = objGet(obj, "a");
    const b = objGet(obj, "b");
    if (a !== null && b !== null && canonicalExprKey(a) === canonicalExprKey(b)) {
      return true;
    }
  }
  return null;
}

function isTriviallyTrueEnsure(val: JsonValue): boolean {
  const obj = asObj(val);
  if (obj === null) return true;
  const op = asString(objGet(obj, "op"));
  if (op === null || op.trim().length === 0) return true;
  return evalConstBool(val, 0) === true;
}

export function isNonVacuousStrongSpec(specJsonText: string): boolean {
  const jp = parseJson(specJsonText);
  if (!jp.ok) return false;
  const root = asObj(jp.value);
  if (root === null) return false;
  if (asString(objGet(root, "schema")) !== "zerolang-spec-v1") return false;
  const ensures = asArr(objGet(root, "ensures"));
  if (ensures === null || ensures.length === 0) return false;
  for (let i = 0; i < ensures.length; i++) {
    if (!isTriviallyTrueEnsure(ensures[i]!)) {
      return true;
    }
  }
  return false;
}

export type JsonSpecCouplingSummary = {
  readonly readBlind: boolean;
  readonly writeBlind: boolean;
  readonly safetyOnly: boolean;
};

/** Returns true when a contract's `memory.side_effect_class` permits writes to linear/guest memory. */
export function isMemoryWriteSideEffectClass(sideEffectClass: string | null | undefined): boolean {
  return (
    sideEffectClass === "mem_write" ||
    sideEffectClass === "stateful_arena" ||
    sideEffectClass === "atomic_wait"
  );
}

function contractMemorySideEffectClass(contractObj: ReturnType<typeof asObj>): string | null {
  if (contractObj === null) return null;
  const mem = asObj(objGet(contractObj, "memory"));
  if (mem === null) return null;
  return asString(objGet(mem, "side_effect_class"));
}

/**
 * Frozen per-pointer syntactic memory-coupling classifier over raw `spec.json` + optional
 * contract JSON object (no `src/experimental/` imports so `src/verify/` stays TCB-isolated).
 * Follows referenced `lets` and `folds` from `ensures`.
 */
export function classifyRawSpecMemoryCoupling(
  specJsonText: string,
  contractObj: ReturnType<typeof asObj> = null,
): JsonSpecCouplingSummary {
  const jp = parseJson(specJsonText);
  if (!jp.ok) return { readBlind: false, writeBlind: false, safetyOnly: true };
  const root = asObj(jp.value);
  if (root === null) return { readBlind: false, writeBlind: false, safetyOnly: true };

  const readPtrs: string[] = [];
  const writePtrs: string[] = [];
  const specParams = asArr(objGet(root, "params"));
  let paramItems = specParams;
  if (paramItems === null && contractObj !== null) {
    const abi = asObj(objGet(contractObj, "abi"));
    paramItems = abi !== null ? asArr(objGet(abi, "params")) : null;
  }
  if (paramItems !== null) {
    for (let i = 0; i < paramItems.length; i++) {
      const p = asObj(paramItems[i] ?? null);
      if (p === null) continue;
      const name = asString(objGet(p, "name"));
      if (name === null) continue;
      const kind = asString(objGet(p, "kind"));
      const hasSpan =
        objGet(p, "span_bytes") !== null ||
        objGet(p, "span_param") !== null ||
        objGet(p, "fixed_span") !== null;
      if (kind !== "ptr" && !hasSpan) continue;
      const access = asString(objGet(p, "access")) ?? "";
      if (access === "write" || access === "readwrite") writePtrs.push(name);
      if (access === "read" || access === "readwrite" || access === "") readPtrs.push(name);
    }
  }
  const contractWritesMem = isMemoryWriteSideEffectClass(contractMemorySideEffectClass(contractObj));

  const prePtrs = new Set<string>();
  const postPtrs = new Set<string>();
  const letsUsed = new Set<string>();
  const foldsUsed = new Set<string>();

  const walk = (node: JsonValue | null): void => {
    if (node === null) return;
    if (node.kind === "arr") {
      for (let i = 0; i < node.items.length; i++) walk(node.items[i] ?? null);
      return;
    }
    if (node.kind !== "obj") return;
    const op = asString(objGet(node, "op"));
    if (op !== null) {
      if (op.startsWith("load_")) {
        const mem = asString(objGet(node, "mem"));
        const ptr = asString(objGet(node, "ptr"));
        if (ptr !== null) {
          if (mem === "post") postPtrs.add(ptr);
          else prePtrs.add(ptr);
        }
      } else if (op === "let") {
        const name = asString(objGet(node, "name"));
        if (name !== null) letsUsed.add(name);
      } else if (op === "fold" || op.startsWith("fold_")) {
        const name = asString(objGet(node, "name"));
        if (name !== null) foldsUsed.add(name);
        const ptr = asString(objGet(node, "ptr"));
        if (ptr !== null) prePtrs.add(ptr);
        const ptr2 = asString(objGet(node, "ptr2"));
        if (ptr2 !== null) prePtrs.add(ptr2);
      }
    }
    for (let i = 0; i < node.values.length; i++) walk(node.values[i] ?? null);
  };

  const ensures = asArr(objGet(root, "ensures"));
  if (ensures !== null) {
    for (let i = 0; i < ensures.length; i++) walk(ensures[i] ?? null);
  }

  const letMap = new Map<string, JsonValue>();
  const rawLets = objGet(root, "lets");
  const letsArr = asArr(rawLets);
  if (letsArr !== null) {
    for (let i = 0; i < letsArr.length; i++) {
      const l = asObj(letsArr[i] ?? null);
      const n = l !== null ? asString(objGet(l, "name")) : null;
      if (l !== null && n !== null) letMap.set(n, l);
    }
  } else {
    const letsObj = asObj(rawLets);
    if (letsObj !== null) {
      for (let i = 0; i < letsObj.keys.length; i++) {
        const k = letsObj.keys[i];
        const v = letsObj.values[i];
        if (k !== undefined && v !== undefined) letMap.set(k, v);
      }
    }
  }
  const foldMap = new Map<string, JsonValue>();
  const rawFolds = objGet(root, "folds");
  const foldsArr = asArr(rawFolds);
  if (foldsArr !== null) {
    for (let i = 0; i < foldsArr.length; i++) {
      const f = asObj(foldsArr[i] ?? null);
      const n = f !== null ? asString(objGet(f, "name")) : null;
      if (f !== null && n !== null) foldMap.set(n, f);
    }
  } else {
    const foldsObj = asObj(rawFolds);
    if (foldsObj !== null) {
      for (let i = 0; i < foldsObj.keys.length; i++) {
        const k = foldsObj.keys[i];
        const v = foldsObj.values[i];
        if (k !== undefined && v !== undefined) foldMap.set(k, v);
      }
    }
  }

  const seenLets = new Set<string>();
  const seenFolds = new Set<string>();
  let changed = true;
  while (changed) {
    changed = false;
    for (const ln of Array.from(letsUsed)) {
      if (seenLets.has(ln)) continue;
      seenLets.add(ln);
      changed = true;
      const lv = letMap.get(ln);
      if (lv !== undefined) walk(lv);
    }
    for (const fn of Array.from(foldsUsed)) {
      if (seenFolds.has(fn)) continue;
      seenFolds.add(fn);
      changed = true;
      const fv = foldMap.get(fn);
      if (fv !== undefined) {
        const fObj = asObj(fv);
        if (fObj !== null) {
          const p1 = asString(objGet(fObj, "ptr"));
          if (p1 !== null) prePtrs.add(p1);
          const p2 = asString(objGet(fObj, "ptr2"));
          if (p2 !== null) prePtrs.add(p2);
        }
        walk(fv);
      }
    }
  }

  const readBlind = readPtrs.some((p) => !prePtrs.has(p) && !postPtrs.has(p));
  const writeBlind =
    writePtrs.some((p) => !postPtrs.has(p)) || (contractWritesMem && writePtrs.length === 0);
  return { readBlind, writeBlind, safetyOnly: readBlind || writeBlind };
}

function proofTargetMatchesArch(target: string, arch: CoverageArch): boolean {
  if (arch === "x86_64") return target === "linux-x86_64";
  if (arch === "aarch64") return target === "linux-aarch64";
  if (arch === "wasm32") return target === "wasm32" || target.startsWith("wasm32-");
  return target === "wasm64" || target.startsWith("wasm64-");
}

const MAX_RAW_RET_EXPR_DEPTH = 64;
const MAX_RAW_RET_EXPR_NODES = 4096;

type RawRetExprOutcome = {
  readonly ok: boolean;
  readonly hasExit: boolean;
  readonly code: string;
  readonly message: string;
};

type RawRetExprCheckState = {
  nodes: number;
  readonly maxNodes: number;
  readonly memo: Map<string, RawRetExprOutcome>;
  readonly visiting: Set<string>;
};

export type ProofHintsRetExprCheckResult = {
  readonly ok: boolean;
  readonly code: string;
  readonly message: string;
};

function checkRawRetExprJson(
  val: JsonValue,
  letsObj: ReturnType<typeof asObj>,
  depth: number,
  state: RawRetExprCheckState,
): RawRetExprOutcome {
  state.nodes += 1;
  if (state.nodes > state.maxNodes) {
    return {
      ok: false,
      hasExit: false,
      code: "raw-ret-expr-budget-exceeded",
      message: `ret_exprs check exceeded aggregate node budget (${String(state.maxNodes)})`,
    };
  }
  if (depth > MAX_RAW_RET_EXPR_DEPTH) {
    return {
      ok: false,
      hasExit: false,
      code: "raw-ret-expr-depth-exceeded",
      message: `ret_exprs nesting/alias depth exceeded limit (${String(MAX_RAW_RET_EXPR_DEPTH)})`,
    };
  }
  const obj = asObj(val);
  if (obj === null) {
    return { ok: false, hasExit: false, code: "raw-ret-expr-invalid", message: "ret_exprs node must be a JSON object" };
  }
  const op = asString(objGet(obj, "op"));
  if (op === null) {
    return { ok: false, hasExit: false, code: "raw-ret-expr-invalid", message: "ret_exprs node missing string op" };
  }
  if (op === "let") {
    const letName = asString(objGet(obj, "name"));
    if (letName === null || letsObj === null) {
      return { ok: false, hasExit: false, code: "raw-ret-expr-invalid", message: "ret_exprs references undefined hint let" };
    }
    const cached = state.memo.get(letName);
    if (cached !== undefined) {
      return cached;
    }
    if (state.visiting.has(letName)) {
      return {
        ok: false,
        hasExit: false,
        code: "raw-ret-expr-cyclic-let",
        message: `ret_exprs contains cyclic hint let '${letName}'`,
      };
    }
    const letBody = objGet(letsObj, letName);
    if (letBody === null) {
      return { ok: false, hasExit: false, code: "raw-ret-expr-invalid", message: `ret_exprs references missing hint let '${letName}'` };
    }
    state.visiting.add(letName);
    const resolved = checkRawRetExprJson(letBody, letsObj, depth + 1, state);
    state.visiting.delete(letName);
    state.memo.set(letName, resolved);
    return resolved;
  }
  if (
    op === "forall_u64" ||
    op === "forall_u32" ||
    op === "exists_u64" ||
    op === "exists_u32" ||
    op === "fold" ||
    op === "fold_at" ||
    op === "mem_unchanged_all" ||
    op === "frame_outside" ||
    op === "result" ||
    op === "var"
  ) {
    return {
      ok: false,
      hasExit: false,
      code: "raw-ret-expr-disallowed-op",
      message: `disallowed operator '${op}' in ret_exprs`,
    };
  }
  if (op === "load_u8" || op === "load_u64") {
    const mem = asString(objGet(obj, "mem"));
    if (mem !== "post") {
      return {
        ok: false,
        hasExit: false,
        code: "raw-ret-expr-disallowed-op",
        message: `pre-state memory load '${op}' is forbidden in ret_exprs`,
      };
    }
    const offVal = objGet(obj, "off");
    if (offVal === null) {
      return { ok: false, hasExit: false, code: "raw-ret-expr-invalid", message: `load '${op}' missing off expression` };
    }
    const sub = checkRawRetExprJson(offVal, letsObj, depth + 1, state);
    if (!sub.ok) return sub;
    return { ok: true, hasExit: true, code: "ok", message: "ok" };
  }
  if (
    op === "reg" ||
    op === "flag" ||
    op === "vec_eq" ||
    op === "vec_lane" ||
    op === "vec_lane_sum"
  ) {
    return { ok: true, hasExit: true, code: "ok", message: "ok" };
  }
  if (op === "vec_broadcast_eq") {
    const v = objGet(obj, "value");
    if (v === null) {
      return { ok: false, hasExit: false, code: "raw-ret-expr-invalid", message: "vec_broadcast_eq missing value" };
    }
    const sub = checkRawRetExprJson(v, letsObj, depth + 1, state);
    if (!sub.ok) return sub;
    return { ok: true, hasExit: true, code: "ok", message: "ok" };
  }
  if (op === "lit" || op === "param" || op === "entry_reg") {
    return { ok: true, hasExit: false, code: "ok", message: "ok" };
  }
  let hasExit = false;
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i]!;
    if (k === "op" || k === "sort" || k === "name" || k === "v" || k === "reg" || k === "hex" || k === "rm" || k === "ptr" || k === "mem" || k === "target" || k === "laneBits" || k === "index") {
      continue;
    }
    const child = obj.values[i]!;
    const arr = asArr(child);
    if (arr !== null) {
      for (let j = 0; j < arr.length; j++) {
        const sub = checkRawRetExprJson(arr[j]!, letsObj, depth + 1, state);
        if (!sub.ok) return sub;
        if (sub.hasExit) hasExit = true;
      }
    } else if (asObj(child) !== null) {
      const sub = checkRawRetExprJson(child, letsObj, depth + 1, state);
      if (!sub.ok) return sub;
      if (sub.hasExit) hasExit = true;
    }
  }
  return { ok: true, hasExit, code: "ok", message: "ok" };
}

/**
 * Validates raw `proof.json` hints for strong-spec catalog coverage with memoized DAG `let`
 * resolution and a strict aggregate node/work budget (fails closed on cycles, excessive depth,
 * budget overflow, disallowed `ret_exprs` operators, or missing exit-state observations).
 */
export function checkProofHintsRetExprSoundness(
  proofJsonText: string,
  arch: CoverageArch,
  maxNodes: number = MAX_RAW_RET_EXPR_NODES,
): ProofHintsRetExprCheckResult {
  const jp = parseJson(proofJsonText);
  if (!jp.ok) return { ok: false, code: "raw-hints-invalid", message: "proof.json is not valid JSON" };
  const root = asObj(jp.value);
  if (root === null) return { ok: false, code: "raw-hints-invalid", message: "proof.json root must be a JSON object" };
  if (asString(objGet(root, "schema")) !== "zerolang-proof-hints-v1") {
    return { ok: false, code: "raw-hints-invalid", message: "proof.json schema must be zerolang-proof-hints-v1" };
  }
  const target = asString(objGet(root, "target"));
  if (target === null || !proofTargetMatchesArch(target, arch)) {
    return { ok: false, code: "raw-hints-arch-mismatch", message: "proof.json target does not match bundle arch" };
  }
  const rawRetExprs = objGet(root, "ret_exprs");
  if (rawRetExprs !== null) {
    const reObj = asObj(rawRetExprs);
    if (reObj === null) {
      return { ok: false, code: "raw-ret-expr-invalid", message: "proof.json ret_exprs must be an object" };
    }
    const letsVal = objGet(root, "lets");
    const letsObj = letsVal !== null ? asObj(letsVal) : null;
    const state: RawRetExprCheckState = {
      nodes: 0,
      maxNodes: maxNodes > 0 ? maxNodes : MAX_RAW_RET_EXPR_NODES,
      memo: new Map<string, RawRetExprOutcome>(),
      visiting: new Set<string>(),
    };
    for (let i = 0; i < reObj.values.length; i++) {
      const checked = checkRawRetExprJson(reObj.values[i]!, letsObj, 0, state);
      if (!checked.ok) {
        return { ok: false, code: checked.code, message: checked.message };
      }
      if (!checked.hasExit) {
        return {
          ok: false,
          code: "raw-ret-expr-missing-exit",
          message: "ret_exprs must observe at least one exit machine-state value",
        };
      }
    }
  }
  return { ok: true, code: "ok", message: "ok" };
}

function isValidProofHints(proofJsonText: string, arch: CoverageArch): boolean {
  return checkProofHintsRetExprSoundness(proofJsonText, arch).ok;
}

function findCodeHexForArch(bundleDir: string, arch: CoverageArch): string | null {
  const direct = join(bundleDir, arch, "code.hex");
  if (existsSync(direct)) return direct;
  const srcDir = join(bundleDir, "src", arch);
  if (existsSync(srcDir)) {
    const entries = readdirSync(srcDir).filter((f) => f.endsWith(".hex")).sort();
    if (entries.length > 0) return join(srcDir, entries[0]!);
  }
  return null;
}

function pct(part: number, whole: number): number {
  return whole > 0 ? Math.round((part / whole) * 10000) / 100 : 0;
}

export function measureStrongSpecCatalogCoverage(catalogRoot: string): StrongSpecCatalogReport {
  if (!existsSync(catalogRoot) || !statSync(catalogRoot).isDirectory()) {
    throw new Error(`catalog root does not exist or is not a directory: '${catalogRoot}'`);
  }

  type Acc = {
    total_bundles: number;
    strong_spec_bundles: number;
    strong_spec_with_proof_bundles: number;
    vacuous_spec_bundles: number;
    memory_coupled_bundles: number;
    safety_only_bundles: number;
    safety_only_read_blind_bundles: number;
    safety_only_write_blind_bundles: number;
    total_exec_bytes: number;
    strong_spec_bytes: number;
    strong_spec_with_proof_bytes: number;
  };
  const accs = new Map<CoverageArch, Acc>();
  for (let i = 0; i < COVERAGE_ARCHES.length; i++) {
    accs.set(COVERAGE_ARCHES[i]!, {
      total_bundles: 0,
      strong_spec_bundles: 0,
      strong_spec_with_proof_bundles: 0,
      vacuous_spec_bundles: 0,
      memory_coupled_bundles: 0,
      safety_only_bundles: 0,
      safety_only_read_blind_bundles: 0,
      safety_only_write_blind_bundles: 0,
      total_exec_bytes: 0,
      strong_spec_bytes: 0,
      strong_spec_with_proof_bytes: 0,
    });
  }

  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir).sort()) {
      const full = join(dir, ent);
      const st = statSync(full);
      if (!st.isDirectory()) continue;
      const manifestPath = join(full, "manifest.json");
      if (existsSync(manifestPath)) {
        const mp = parseJson(readFileSync(manifestPath, "utf8"));
        const mObj = mp.ok ? asObj(mp.value) : null;
        if (mObj !== null && asString(objGet(mObj, "schema")) === "zerolang-manifest-v3") {
          const archesObj = asObj(objGet(mObj, "arches"));
          if (archesObj !== null) {
            for (let ai = 0; ai < COVERAGE_ARCHES.length; ai++) {
              const arch = COVERAGE_ARCHES[ai]!;
              const archKey = arch === "aarch64" ? "arm64" : arch;
              if (asObj(objGet(archesObj, archKey)) === null) continue;
              const archDir = join(full, archKey);
              const hexPath = join(archDir, "code.hex");
              if (!existsSync(hexPath)) continue;
              const parsed = parseHexWithMap(readFileSync(hexPath, "utf8"), hexPath);
              if (!parsed.ok) {
                throw new Error(`failed to parse catalog hex '${hexPath}': ${parsed.error.message}`);
              }
              const byteLen = parsed.map.bytes.length;
              const a = accs.get(arch)!;
              a.total_bundles += 1;
              a.total_exec_bytes += byteLen;

              const resolvedSpec = resolveBundleFileOnDisk(archDir, "spec.json");
              const hasSpecFile = resolvedSpec !== null;
              const specText = hasSpecFile ? readFileSync(resolvedSpec.path, "utf8") : "";
              const strongSpecValid = hasSpecFile ? isNonVacuousStrongSpec(specText) : false;
              if (hasSpecFile && !strongSpecValid) {
                a.vacuous_spec_bundles += 1;
              }
              if (strongSpecValid) {
                a.strong_spec_bundles += 1;
                a.strong_spec_bytes += byteLen;

                const archObj = asObj(objGet(archesObj, archKey));
                const contractObj = archObj !== null ? asObj(objGet(archObj, "contract")) : null;
                const coupling = classifyRawSpecMemoryCoupling(specText, contractObj);
                if (coupling.safetyOnly) {
                  a.safety_only_bundles += 1;
                  if (coupling.readBlind) a.safety_only_read_blind_bundles += 1;
                  if (coupling.writeBlind) a.safety_only_write_blind_bundles += 1;
                } else {
                  a.memory_coupled_bundles += 1;
                }

                const resolvedProof = resolveBundleFileOnDisk(archDir, "proof.json");
                if (resolvedProof !== null && isValidProofHints(readFileSync(resolvedProof.path, "utf8"), arch)) {
                  a.strong_spec_with_proof_bundles += 1;
                  a.strong_spec_with_proof_bytes += byteLen;
                }
              }
            }
          }
          continue;
        }
      }
      const contractPath = join(full, "contract.json");
      if (existsSync(contractPath)) {
        const specPath = join(full, "spec.json");
        const hasSpecFile = existsSync(specPath);
        const specText = hasSpecFile ? readFileSync(specPath, "utf8") : "";
        const strongSpecValid = hasSpecFile ? isNonVacuousStrongSpec(specText) : false;
        const cParsed = parseJson(readFileSync(contractPath, "utf8"));
        const contractObj = cParsed.ok ? asObj(cParsed.value) : null;
        const coupling = strongSpecValid ? classifyRawSpecMemoryCoupling(specText, contractObj) : null;

        for (let ai = 0; ai < COVERAGE_ARCHES.length; ai++) {
          const arch = COVERAGE_ARCHES[ai]!;
          const hexPath = findCodeHexForArch(full, arch);
          if (hexPath === null) continue;
          const parsed = parseHexWithMap(readFileSync(hexPath, "utf8"), hexPath);
          if (!parsed.ok) {
            throw new Error(`failed to parse catalog hex '${hexPath}': ${parsed.error.message}`);
          }
          const byteLen = parsed.map.bytes.length;
          const a = accs.get(arch)!;
          a.total_bundles += 1;
          a.total_exec_bytes += byteLen;

          if (hasSpecFile && !strongSpecValid) {
            a.vacuous_spec_bundles += 1;
          }
          if (strongSpecValid) {
            a.strong_spec_bundles += 1;
            a.strong_spec_bytes += byteLen;
            if (coupling !== null && coupling.safetyOnly) {
              a.safety_only_bundles += 1;
              if (coupling.readBlind) a.safety_only_read_blind_bundles += 1;
              if (coupling.writeBlind) a.safety_only_write_blind_bundles += 1;
            } else {
              a.memory_coupled_bundles += 1;
            }

            const proofPath = join(full, "proof", arch, "proof.json");
            if (existsSync(proofPath) && isValidProofHints(readFileSync(proofPath, "utf8"), arch)) {
              a.strong_spec_with_proof_bundles += 1;
              a.strong_spec_with_proof_bytes += byteLen;
            }
          }
        }
      } else {
        walk(full);
      }
    }
  };
  walk(catalogRoot);

  const per_arch: StrongSpecArchSummary[] = [];
  let total_bundles = 0;
  let total_exec_bytes = 0;
  let strong_spec_bundles = 0;
  let strong_spec_bytes = 0;
  let strong_spec_with_proof_bundles = 0;
  let strong_spec_with_proof_bytes = 0;

  for (let i = 0; i < COVERAGE_ARCHES.length; i++) {
    const arch = COVERAGE_ARCHES[i]!;
    const a = accs.get(arch)!;
    total_bundles += a.total_bundles;
    total_exec_bytes += a.total_exec_bytes;
    strong_spec_bundles += a.strong_spec_bundles;
    strong_spec_bytes += a.strong_spec_bytes;
    strong_spec_with_proof_bundles += a.strong_spec_with_proof_bundles;
    strong_spec_with_proof_bytes += a.strong_spec_with_proof_bytes;
    per_arch.push({
      arch,
      total_bundles: a.total_bundles,
      strong_spec_bundles: a.strong_spec_bundles,
      strong_spec_with_proof_bundles: a.strong_spec_with_proof_bundles,
      vacuous_spec_bundles: a.vacuous_spec_bundles,
      memory_coupled_bundles: a.memory_coupled_bundles,
      safety_only_bundles: a.safety_only_bundles,
      safety_only_read_blind_bundles: a.safety_only_read_blind_bundles,
      safety_only_write_blind_bundles: a.safety_only_write_blind_bundles,
      total_exec_bytes: a.total_exec_bytes,
      strong_spec_bytes: a.strong_spec_bytes,
      strong_spec_with_proof_bytes: a.strong_spec_with_proof_bytes,
      strong_spec_byte_pct: pct(a.strong_spec_bytes, a.total_exec_bytes),
      strong_spec_with_proof_byte_pct: pct(a.strong_spec_with_proof_bytes, a.total_exec_bytes),
    });
  }

  const canonical = JSON.stringify({
    schema: "zerolang-strong-spec-coverage-v1",
    per_arch,
    total_bundles,
    total_exec_bytes,
    strong_spec_bundles,
    strong_spec_bytes,
    strong_spec_with_proof_bundles,
    strong_spec_with_proof_bytes,
  });
  const report_sha256 = "sha256:" + createHash("sha256").update(canonical, "utf8").digest("hex");

  return {
    schema: "zerolang-strong-spec-coverage-v1",
    per_arch,
    total_bundles,
    total_exec_bytes,
    strong_spec_bundles,
    strong_spec_bytes,
    strong_spec_with_proof_bundles,
    strong_spec_with_proof_bytes,
    report_sha256,
  };
}

export function toPromotionArchCoverage(
  report: StrongSpecCatalogReport,
  hol4VerifiedBytesByArch: Readonly<Partial<Record<CoverageArch, number>>> = {},
): ArchByteCoverage[] {
  const out: ArchByteCoverage[] = [];
  for (let i = 0; i < report.per_arch.length; i++) {
    const row = report.per_arch[i]!;
    out.push({
      arch: row.arch,
      total_exec_bytes: row.total_exec_bytes,
      mechanized_certified_bytes: hol4VerifiedBytesByArch[row.arch] ?? 0,
    });
  }
  return out;
}
