/**
 * Rely-guarantee specification parser and SMT obligation builders for WebAssembly
 * shared-memory functional proofs (`P4.5`: `--concurrency-model disjoint-regions | rely-guarantee`).
 *
 * Pure TypeScript using `src/catalog/json.ts` (zero `JSON.parse`, zero `BigInt`) so Node 24
 * and `scriptc --strict` stay in exact agreement.
 */
import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../../catalog/json.ts";
import type { WasmOwnershipSpec } from "../../wasm/ownership.ts";

export const WASM_RG_SCHEMA = "zerolang-wasm-rg-v1";
export const MAX_WASM_RG_INVARIANTS = 64;

export type WasmRgMonotonic = "none" | "nondecreasing" | "nonincreasing";

export type WasmAtomicInvariant = {
  readonly name: string;
  readonly base: number;
  readonly len: number;
  readonly width: 4 | 8;
  readonly min: number | null;
  readonly max: number | null;
  readonly monotonic: WasmRgMonotonic;
};

export type WasmRelyGuaranteeSpec = {
  readonly schema: typeof WASM_RG_SCHEMA;
  readonly invariants: readonly WasmAtomicInvariant[];
};

const ALLOWED_RG_ROOT_KEYS = new Set<string>(["schema", "invariants"]);
const ALLOWED_RG_INV_KEYS = new Set<string>(["name", "base", "len", "width", "min", "max", "monotonic"]);

/** Parses and structurally validates a `zerolang-wasm-rg-v1` rely-guarantee JSON document. */
export function parseWasmRelyGuaranteeJson(
  text: string,
): { readonly ok: true; readonly spec: WasmRelyGuaranteeSpec } | { readonly ok: false; readonly message: string } {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, message: "invalid rely-guarantee JSON: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, message: "rely-guarantee spec root must be a JSON object" };
  }
  for (let i = 0; i < root.keys.length; i++) {
    const k = root.keys[i]!;
    if (!ALLOWED_RG_ROOT_KEYS.has(k)) {
      return { ok: false, message: `unknown key '${k}' in rely-guarantee spec` };
    }
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== WASM_RG_SCHEMA) {
    return { ok: false, message: `rely-guarantee schema must be '${WASM_RG_SCHEMA}', got '${schema ?? "(missing)"}'` };
  }
  const invArr = asArr(objGet(root, "invariants"));
  if (invArr === null || invArr.length === 0) {
    return { ok: false, message: "rely-guarantee spec requires a non-empty 'invariants' array" };
  }
  if (invArr.length > MAX_WASM_RG_INVARIANTS) {
    return { ok: false, message: `rely-guarantee spec exceeds maximum of ${String(MAX_WASM_RG_INVARIANTS)} invariants` };
  }

  const invariants: WasmAtomicInvariant[] = [];
  const seenNames = new Set<string>();
  for (let i = 0; i < invArr.length; i++) {
    const item = asObj(invArr[i] ?? null);
    if (item === null) {
      return { ok: false, message: `invariants[${String(i)}] must be an object` };
    }
    for (let j = 0; j < item.keys.length; j++) {
      const k = item.keys[j]!;
      if (!ALLOWED_RG_INV_KEYS.has(k)) {
        return { ok: false, message: `unknown key '${k}' in invariants[${String(i)}]` };
      }
    }
    const name = asString(objGet(item, "name"));
    if (name === null || name.length === 0 || name.length > 64 || !/^[a-zA-Z0-9_.-]+$/.test(name)) {
      return { ok: false, message: `invariants[${String(i)}].name must be a non-empty identifier` };
    }
    if (seenNames.has(name)) {
      return { ok: false, message: `duplicate invariant name '${name}'` };
    }
    seenNames.add(name);

    const base = asSafeInt(objGet(item, "base"));
    const len = asSafeInt(objGet(item, "len"));
    const width = asSafeInt(objGet(item, "width"));
    if (base === null || base < 0) {
      return { ok: false, message: `invariants[${String(i)}].base must be a non-negative safe integer` };
    }
    if (len === null || len <= 0) {
      return { ok: false, message: `invariants[${String(i)}].len must be a positive safe integer` };
    }
    if (width !== 4 && width !== 8) {
      return { ok: false, message: `invariants[${String(i)}].width must be 4 or 8` };
    }
    if (base % width !== 0 || len % width !== 0) {
      return { ok: false, message: `invariants[${String(i)}] base and len must be aligned to width ${String(width)}` };
    }

    const rawMin = objGet(item, "min");
    const rawMax = objGet(item, "max");
    let minVal: number | null = null;
    let maxVal: number | null = null;
    const upperBound = width === 4 ? 0xffffffff : Number.MAX_SAFE_INTEGER;
    if (rawMin !== undefined && rawMin !== null && rawMin.kind !== "null") {
      const m = asSafeInt(rawMin);
      if (m === null || m < 0 || m > upperBound) {
        return { ok: false, message: `invariants[${String(i)}].min must be an integer in [0, ${String(upperBound)}]` };
      }
      minVal = m;
    }
    if (rawMax !== undefined && rawMax !== null && rawMax.kind !== "null") {
      const m = asSafeInt(rawMax);
      if (m === null || m < 0 || m > upperBound) {
        return { ok: false, message: `invariants[${String(i)}].max must be an integer in [0, ${String(upperBound)}]` };
      }
      maxVal = m;
    }
    if (minVal !== null && maxVal !== null && minVal > maxVal) {
      return { ok: false, message: `invariants[${String(i)}].min (${String(minVal)}) exceeds max (${String(maxVal)})` };
    }

    const rawMono = objGet(item, "monotonic");
    let monotonic: WasmRgMonotonic = "none";
    if (rawMono !== undefined && rawMono !== null && rawMono.kind !== "null") {
      const ms = asString(rawMono);
      if (ms !== "none" && ms !== "nondecreasing" && ms !== "nonincreasing") {
        return { ok: false, message: `invariants[${String(i)}].monotonic must be 'none', 'nondecreasing', or 'nonincreasing'` };
      }
      monotonic = ms;
    }
    if (minVal === null && maxVal === null && monotonic === "none") {
      return { ok: false, message: `invariants[${String(i)}] must specify at least one of min, max, or monotonic` };
    }

    const invEnd = base + len;
    for (let prev = 0; prev < invariants.length; prev++) {
      const p = invariants[prev]!;
      const pEnd = p.base + p.len;
      if (base < pEnd && p.base < invEnd) {
        return {
          ok: false,
          message: `rely-guarantee invariants '${p.name}' and '${name}' overlap in linear memory`,
        };
      }
    }

    invariants.push({ name, base, len, width, min: minVal, max: maxVal, monotonic });
  }

  return { ok: true, spec: { schema: WASM_RG_SCHEMA, invariants } };
}

/**
 * Verifies every rely-guarantee atomic invariant lies completely inside a declared `atomic_only`
 * region of the `WasmOwnershipSpec` partition (refusing `shared_ro`, `thread_private`, or unowned bytes).
 */
export function validateRgInvariantsAgainstOwnership(
  rg: WasmRelyGuaranteeSpec,
  ownership: WasmOwnershipSpec,
): { readonly ok: true } | { readonly ok: false; readonly message: string } {
  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    const invEnd = inv.base + inv.len;
    let covered = false;
    for (let j = 0; j < ownership.regions.length; j++) {
      const reg = ownership.regions[j]!;
      if (reg.kind !== "atomic_only") continue;
      if (inv.base >= reg.base && invEnd <= reg.base + reg.size) {
        covered = true;
        break;
      }
    }
    if (!covered) {
      return {
        ok: false,
        message: `rely-guarantee invariant '${inv.name}' [${String(inv.base)}, ${String(invEnd)}) is not contained within any declared atomic_only ownership region`,
      };
    }
  }
  return { ok: true };
}

function bvConstHex(v: number, bits: 32 | 64): string {
  if (bits === 32) {
    return "#x" + (v >>> 0).toString(16).padStart(8, "0");
  }
  const hi = Math.floor(v / 4294967296) >>> 0;
  const lo = (v - hi * 4294967296) >>> 0;
  return "#x" + hi.toString(16).padStart(8, "0") + lo.toString(16).padStart(8, "0");
}

function addrInInvariantCond(
  addrExpr: string,
  inv: WasmAtomicInvariant,
  isMemory64: boolean,
): string {
  const addrBits: 32 | 64 = isMemory64 ? 64 : 32;
  const loHex = bvConstHex(inv.base, addrBits);
  const hiHex = bvConstHex(inv.base + inv.len, addrBits);
  return `(and (bvuge ${addrExpr} ${loHex}) (bvult ${addrExpr} ${hiHex}))`;
}

/**
 * Builds the SMT rely assumption on a freshly read atomic value `valExpr` of byte width `nb`:
 * for every invariant matching `nb`, if `addrExpr` falls inside `[base, base + len)`, `valExpr`
 * satisfies `[min, max]`.
 */
export function buildRgRelyAssumption(
  addrExpr: string,
  nb: number,
  valExpr: string,
  rg: WasmRelyGuaranteeSpec,
  isMemory64: boolean,
): string | null {
  if (nb !== 4 && nb !== 8) return null;
  const bits: 32 | 64 = nb === 8 ? 64 : 32;
  const clauses: string[] = [];
  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    if (inv.width !== nb) continue;
    const conds: string[] = [];
    if (inv.min !== null) conds.push(`(bvuge ${valExpr} ${bvConstHex(inv.min, bits)})`);
    if (inv.max !== null) conds.push(`(bvule ${valExpr} ${bvConstHex(inv.max, bits)})`);
    if (conds.length === 0) continue;
    const pred = conds.length === 1 ? conds[0]! : `(and ${conds.join(" ")})`;
    clauses.push(`(=> ${addrInInvariantCond(addrExpr, inv, isMemory64)} ${pred})`);
  }
  if (clauses.length === 0) return null;
  return clauses.length === 1 ? clauses[0]! : `(and ${clauses.join(" ")})`;
}

/**
 * Builds the SMT guarantee obligation that an atomic write / RMW / cmpxchg must prove:
 * for every matching invariant whose `[base, base + len)` contains `addrExpr`, `newValExpr`
 * satisfies `[min, max]` and any monotonicity constraint relative to `oldValExpr`.
 *
 * Returns `{ ok: false }` if a plain `atomic.store` (no `oldValExpr`) targets a monotonic
 * invariant, failing closed rather than assuming monotonicity.
 */
export function buildRgGuaranteeObligation(
  addrExpr: string,
  nb: number,
  oldValExpr: string | null,
  newValExpr: string,
  rg: WasmRelyGuaranteeSpec,
  isMemory64: boolean,
): { readonly ok: true; readonly formula: string | null } | { readonly ok: false; readonly message: string } {
  if (nb !== 4 && nb !== 8) {
    // Reject narrow atomic writes (1-byte / 2-byte) if ANY invariant covers an atomic_only region
    // so sub-word writes cannot silently corrupt a 32/64-bit invariant.
    if (rg.invariants.length > 0) {
      return {
        ok: false,
        message: `narrow ${String(nb)}-byte atomic write cannot preserve 32/64-bit rely-guarantee invariants`,
      };
    }
    return { ok: true, formula: null };
  }
  const bits: 32 | 64 = nb === 8 ? 64 : 32;
  const clauses: string[] = [];
  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    if (inv.width !== nb) {
      // Mismatched width write into an invariant region is unsafe: require addr outside the invariant!
      clauses.push(`(not ${addrInInvariantCond(addrExpr, inv, isMemory64)})`);
      continue;
    }
    const inReg = addrInInvariantCond(addrExpr, inv, isMemory64);
    const conds: string[] = [];
    if (inv.min !== null) conds.push(`(bvuge ${newValExpr} ${bvConstHex(inv.min, bits)})`);
    if (inv.max !== null) conds.push(`(bvule ${newValExpr} ${bvConstHex(inv.max, bits)})`);
    if (inv.monotonic === "nondecreasing") {
      if (oldValExpr === null) {
        // Plain atomic.store has no observed prior value: can only preserve nondecreasing if outside region!
        clauses.push(`(not ${inReg})`);
        continue;
      }
      conds.push(`(bvuge ${newValExpr} ${oldValExpr})`);
    } else if (inv.monotonic === "nonincreasing") {
      if (oldValExpr === null) {
        clauses.push(`(not ${inReg})`);
        continue;
      }
      conds.push(`(bvule ${newValExpr} ${oldValExpr})`);
    }
    if (conds.length > 0) {
      const pred = conds.length === 1 ? conds[0]! : `(and ${conds.join(" ")})`;
      clauses.push(`(=> ${inReg} ${pred})`);
    }
  }
  if (clauses.length === 0) return { ok: true, formula: null };
  return { ok: true, formula: clauses.length === 1 ? clauses[0]! : `(and ${clauses.join(" ")})` };
}

/** True when a concurrency model produces a conditional (premise-dependent) proof verdict. */
export function isConditionalConcurrencyModel(model: string | null | undefined): boolean {
  return model === "disjoint-regions" || model === "rely-guarantee";
}
