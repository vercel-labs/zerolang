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

/**
 * Exact non-wrapping address constant: 64-bit for wasm32 (so exclusive end `2^32` is
 * `#x0000000100000000` and never wraps to 0), 65-bit for wasm64 (`(concat #b0 #x...)`).
 */
function bvConstWide(v: number, isMemory64: boolean): string {
  const hex64 = bvConstHex(v, 64);
  return isMemory64 ? `(concat #b0 ${hex64})` : hex64;
}

/** Zero-extends a 32-bit wasm32 address to 64 bits, or a 64-bit wasm64 address to 65 bits. */
function zextAddrWide(addrExpr: string, isMemory64: boolean): string {
  return isMemory64 ? `(concat #b0 ${addrExpr})` : `((_ zero_extend 32) ${addrExpr})`;
}

/** Exact non-wrapping byte-range overlap predicate: `[addr, addr + nb) ∩ [base, base + len) ≠ ∅`. */
function rangesOverlapCond(
  addrExpr: string,
  nb: number,
  base: number,
  len: number,
  isMemory64: boolean,
): string {
  const aStart = zextAddrWide(addrExpr, isMemory64);
  const aEnd = `(bvadd ${aStart} ${bvConstWide(nb, isMemory64)})`;
  const rStart = bvConstWide(base, isMemory64);
  const rEnd = bvConstWide(base + len, isMemory64);
  return `(and (bvult ${aStart} ${rEnd}) (bvult ${rStart} ${aEnd}))`;
}

/** Exact non-wrapping byte-range containment predicate: `[addr, addr + nb) ⊆ [base, base + len)`. */
function rangeContainedCond(
  addrExpr: string,
  nb: number,
  base: number,
  len: number,
  isMemory64: boolean,
): string {
  const aStart = zextAddrWide(addrExpr, isMemory64);
  const aEnd = `(bvadd ${aStart} ${bvConstWide(nb, isMemory64)})`;
  const rStart = bvConstWide(base, isMemory64);
  const rEnd = bvConstWide(base + len, isMemory64);
  return `(and (bvuge ${aStart} ${rStart}) (bvule ${aEnd} ${rEnd}))`;
}

/**
 * Builds the SMT rely assumption on a freshly read atomic value `valExpr` of byte width `nb`:
 * for every invariant matching `nb`, if `[addr, addr + nb) ⊆ [base, base + len)` (checked in
 * exact non-wrapping 64/65-bit arithmetic), `valExpr` satisfies `[min, max]`.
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
    clauses.push(`(=> ${rangeContainedCond(addrExpr, nb, inv.base, inv.len, isMemory64)} ${pred})`);
  }
  if (clauses.length === 0) return null;
  return clauses.length === 1 ? clauses[0]! : `(and ${clauses.join(" ")})`;
}

/**
 * Builds the SMT guarantee obligation that an atomic write / RMW / cmpxchg of byte width `nb`
 * at `addrExpr` must prove against EVERY rely-guarantee invariant using exact non-wrapping
 * byte-range overlap (`[addr, addr + nb) ∩ [inv.base, inv.base + inv.len) ≠ ∅`):
 * - Any overlapping write of mismatched width (narrower OR wider) is forbidden (`(not overlap)`).
 * - Any overlapping matching-width write must lie completely inside `[inv.base, inv.base + inv.len)`
 *   (no boundary-straddling writes) and preserve `[min, max]` and monotonicity.
 */
export function buildRgGuaranteeObligation(
  addrExpr: string,
  nb: number,
  oldValExpr: string | null,
  newValExpr: string,
  rg: WasmRelyGuaranteeSpec,
  isMemory64: boolean,
): { readonly ok: true; readonly formula: string | null } | { readonly ok: false; readonly message: string } {
  if (rg.invariants.length === 0) return { ok: true, formula: null };
  const clauses: string[] = [];
  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    const overlaps = rangesOverlapCond(addrExpr, nb, inv.base, inv.len, isMemory64);
    if (inv.width !== nb) {
      // Any narrower OR wider atomic write whose byte range overlaps this invariant is unsafe!
      clauses.push(`(not ${overlaps})`);
      continue;
    }
    const bits: 32 | 64 = nb === 8 ? 64 : 32;
    const contained = rangeContainedCond(addrExpr, nb, inv.base, inv.len, isMemory64);
    const conds: string[] = [contained];
    if (inv.min !== null) conds.push(`(bvuge ${newValExpr} ${bvConstHex(inv.min, bits)})`);
    if (inv.max !== null) conds.push(`(bvule ${newValExpr} ${bvConstHex(inv.max, bits)})`);
    if (inv.monotonic === "nondecreasing") {
      if (oldValExpr === null) {
        clauses.push(`(not ${overlaps})`);
        continue;
      }
      conds.push(`(bvuge ${newValExpr} ${oldValExpr})`);
    } else if (inv.monotonic === "nonincreasing") {
      if (oldValExpr === null) {
        clauses.push(`(not ${overlaps})`);
        continue;
      }
      conds.push(`(bvule ${newValExpr} ${oldValExpr})`);
    }
    const pred = conds.length === 1 ? conds[0]! : `(and ${conds.join(" ")})`;
    clauses.push(`(=> ${overlaps} ${pred})`);
  }
  if (clauses.length === 0) return { ok: true, formula: null };
  return { ok: true, formula: clauses.length === 1 ? clauses[0]! : `(and ${clauses.join(" ")})` };
}

/**
 * Exact non-wrapping SMT predicate that is `true` iff single byte address `byteAddrExpr`
 * belongs either to a `shared_ro` region or to THIS thread's own `thread_private` slice
 * `[base + tid * stride, base + (tid + 1) * stride)` (and is therefore guaranteed not written
 * by any concurrent thread under the ownership assumptions).
 *
 * Every byte for which this predicate is `false` (all `atomic_only` cells, all peer threads'
 * `thread_private` slices, and all unowned memory) is havoced in post-state assertions.
 */
export function buildOwnedOrReadOnlyByteCond(
  byteAddrExpr: string,
  ownership: WasmOwnershipSpec,
  tidExpr: string | null,
  tidIsI64: boolean,
  isMemory64: boolean,
): string {
  const aWide = zextAddrWide(byteAddrExpr, isMemory64);
  const tidWide =
    tidExpr === null
      ? null
      : isMemory64
        ? (tidIsI64 ? `(concat #b0 ${tidExpr})` : `((_ zero_extend 33) ${tidExpr})`)
        : (tidIsI64 ? tidExpr : `((_ zero_extend 32) ${tidExpr})`);
  const disjuncts: string[] = [];
  for (let i = 0; i < ownership.regions.length; i++) {
    const reg = ownership.regions[i]!;
    if (reg.kind === "shared_ro") {
      const rStart = bvConstWide(reg.base, isMemory64);
      const rEnd = bvConstWide(reg.base + reg.size, isMemory64);
      disjuncts.push(`(and (bvuge ${aWide} ${rStart}) (bvult ${aWide} ${rEnd}))`);
    } else if (reg.kind === "thread_private" && tidWide !== null && reg.stride !== undefined && reg.stride > 0) {
      const strideWide = bvConstWide(reg.stride, isMemory64);
      const baseWide = bvConstWide(reg.base, isMemory64);
      const regEndWide = bvConstWide(reg.base + reg.size, isMemory64);
      const maxT = bvConstWide(ownership.maxThreads, isMemory64);
      const sliceLo = `(bvadd ${baseWide} (bvmul ${tidWide} ${strideWide}))`;
      const sliceHi = `(bvadd ${sliceLo} ${strideWide})`;
      disjuncts.push(
        `(and (bvult ${tidWide} ${maxT}) (bvuge ${aWide} ${sliceLo}) (bvult ${aWide} ${sliceHi}) (bvult ${aWide} ${regEndWide}))`,
      );
    }
  }
  if (disjuncts.length === 0) return "false";
  return disjuncts.length === 1 ? disjuncts[0]! : `(or ${disjuncts.join(" ")})`;
}

/** True when a concurrency model produces a conditional (premise-dependent) proof verdict. */
export function isConditionalConcurrencyModel(model: string | null | undefined): boolean {
  return model === "disjoint-regions" || model === "rely-guarantee";
}
