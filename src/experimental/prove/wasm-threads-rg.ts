/**
 * Rely-guarantee specification parser and SMT obligation builders for WebAssembly
 * shared-memory functional proofs (`P4.5`: `--concurrency-model disjoint-regions | rely-guarantee`).
 *
 * Supports:
 *  - Atomic cell widths `{1, 2, 4, 8}` (8-, 16-, 32-, and 64-bit WebAssembly atomics) with
 *    exact non-wrapping overlap obligations across mismatched widths.
 *  - Full 64-bit `U65` bounds (`min`, `max`, relation `bound` and `guard` parsed as decimal or
 *    `0x...` hex strings up to `2^64 - 1`, or safe integers).
 *  - Parameter-referenced dynamic `base` (`base_param` + optional `offset`) and dynamic `len`
 *    (`len_param`), validated against declared `atomic_only` ownership regions with SMT alignment,
 *    non-wrapping linear-memory bounds, containment, and pairwise disjointness proof obligations
 *    (precedent: RGSep parameterized heap assertions, Vafeiadis & Parkinson CONCUR 2007;
 *    Linux eBPF pointer-plus-bounded-offset verifier in `kernel/bpf/verifier.c`).
 *  - Two-cell rely-guarantee relational invariants (`relations`: `ule`, `ult`, `diff_ule`,
 *    `sum_ule`, `imp_uge`) between pairs of disjoint single-cell atomic invariants, with
 *    monotonicity-justified interference stability on both rely and guarantee sides
 *    (precedent: Jones, ACM TOPLAS 1983; Xu, de Roever & He, FAC 1997; Vafeiadis 2008;
 *    WebAssembly Threads SC atomics semantics, Watt et al. PLDI 2019).
 *
 * Pure TypeScript using `src/catalog/json.ts` and `U65` (zero `JSON.parse`, zero `BigInt`)
 * so Node 24 and `scriptc --strict` stay in exact agreement.
 */
import { asArr, asObj, asSafeInt, asString, objGet, parseJson, type JsonValue } from "../../catalog/json.ts";
import type { WasmOwnershipSpec } from "../../wasm/ownership.ts";
import { cmpU65 } from "./eval.ts";
import { parseU65String, u65FromSafeInt, u65Zero } from "./schema.ts";
import type { U65 } from "./types.ts";

export const WASM_RG_SCHEMA = "zerolang-wasm-rg-v1";
export const MAX_WASM_RG_INVARIANTS = 64;
export const MAX_WASM_RG_RELATIONS = 32;
export const MAX_WASM_RG_OBS_PER_PATH = 64;

export type WasmRgWidth = 1 | 2 | 4 | 8;
export type WasmRgBits = 8 | 16 | 32 | 64;
export type WasmRgMonotonic = "none" | "nondecreasing" | "nonincreasing";

export type WasmAtomicInvariant = {
  readonly name: string;
  /** Static byte base when `baseParam === null`, or non-negative byte offset from `baseParam` (default 0). */
  readonly base: number;
  /** Optional spec parameter name or canonical `localN` providing a dynamic runtime base address. */
  readonly baseParam: string | null;
  /** Static positive byte length when `lenParam === null`, or `0` when `lenParam !== null`. */
  readonly len: number;
  /** Optional spec parameter name or canonical `localN` providing a dynamic runtime byte length. */
  readonly lenParam: string | null;
  readonly width: WasmRgWidth;
  readonly min: U65 | null;
  readonly max: U65 | null;
  readonly monotonic: WasmRgMonotonic;
};

export type WasmRgRelationKind = "ule" | "ult" | "diff_ule" | "sum_ule" | "imp_uge";

export type WasmTwoCellRelation = {
  readonly name: string;
  readonly kind: WasmRgRelationKind;
  readonly left: string;
  readonly right: string;
  /** Constant bound for `diff_ule`, `sum_ule`, or `imp_uge` (null when `boundParam` is used or unused). */
  readonly bound: U65 | null;
  /** Optional spec parameter name or canonical `localN` providing a dynamic runtime bound. */
  readonly boundParam: string | null;
  /** Guard threshold for `imp_uge` (`val(left) >= guard => val(right) >= bound`; null for other kinds). */
  readonly guard: U65 | null;
};

export type WasmRelyGuaranteeSpec = {
  readonly schema: typeof WASM_RG_SCHEMA;
  readonly invariants: readonly WasmAtomicInvariant[];
  readonly relations: readonly WasmTwoCellRelation[];
};

/** Resolved SMT parameter expressions for dynamic bases, dynamic lengths, and dynamic relation bounds. */
export type WasmRgResolvedEnv = {
  readonly invBaseExpr: ReadonlyMap<string, string | null>;
  readonly invBaseLocalIdx: ReadonlyMap<string, number | null>;
  readonly invLenExpr: ReadonlyMap<string, string | null>;
  readonly relBoundExpr: ReadonlyMap<string, string | null>;
  /** Raw parameter SMT expression (32-bit or 64-bit) before narrowing, for range-check obligations on 1B/2B relations. */
  readonly relBoundRawExpr: ReadonlyMap<string, string | null>;
  readonly relBoundRawBits: ReadonlyMap<string, 32 | 64>;
};

/** Recorded atomic observation along a symbolic execution path (in SC timestamp order). */
export type WasmRgObservation = {
  readonly addrExpr: string;
  readonly nb: number;
  readonly valExpr: string;
};

const ALLOWED_RG_ROOT_KEYS = new Set<string>(["schema", "invariants", "relations"]);
const ALLOWED_RG_INV_KEYS = new Set<string>([
  "name",
  "base",
  "base_param",
  "offset",
  "len",
  "len_param",
  "width",
  "min",
  "max",
  "monotonic",
]);
const ALLOWED_RG_REL_KEYS = new Set<string>([
  "name",
  "kind",
  "left",
  "right",
  "bound",
  "bound_param",
  "guard",
]);

function isPresent(v: JsonValue | null | undefined): v is JsonValue {
  return v !== undefined && v !== null && v.kind !== "null";
}

function widthToBits(width: WasmRgWidth): WasmRgBits {
  if (width === 1) return 8;
  if (width === 2) return 16;
  if (width === 4) return 32;
  return 64;
}

function maxU65ForWidth(width: WasmRgWidth): U65 {
  if (width === 1) return { lo: 0xff, hi: 0, bit64: 0 };
  if (width === 2) return { lo: 0xffff, hi: 0, bit64: 0 };
  if (width === 4) return { lo: 0xffffffff, hi: 0, bit64: 0 };
  return { lo: 0xffffffff, hi: 0xffffffff, bit64: 0 };
}

function fitsWidthU65(u: U65, width: WasmRgWidth): boolean {
  if (u.bit64 !== 0) return false;
  if (width === 1) return u.hi === 0 && u.lo <= 0xff;
  if (width === 2) return u.hi === 0 && u.lo <= 0xffff;
  if (width === 4) return u.hi === 0;
  return true;
}

function addU65Exact(a: U65, b: U65): U65 {
  const loSum = a.lo + b.lo;
  const c1 = loSum >= 4294967296 ? 1 : 0;
  const lo = loSum >>> 0;
  const hiSum = a.hi + b.hi + c1;
  const c2 = hiSum >= 4294967296 ? 1 : 0;
  const hi = hiSum >>> 0;
  return { lo, hi, bit64: a.bit64 + b.bit64 + c2 };
}

function parseBoundU65(raw: JsonValue, width: WasmRgWidth): U65 | null {
  let u: U65 | null = null;
  if (raw.kind === "num") {
    const n = asSafeInt(raw);
    if (n === null || n < 0) return null;
    u = u65FromSafeInt(n);
  } else if (raw.kind === "str") {
    u = parseU65String(raw.value);
  }
  if (u === null || !fitsWidthU65(u, width)) return null;
  return u;
}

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
  const invByName = new Map<string, WasmAtomicInvariant>();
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
    if (invByName.has(name)) {
      return { ok: false, message: `duplicate invariant name '${name}'` };
    }

    const rawBase = objGet(item, "base");
    const rawBaseParam = objGet(item, "base_param");
    const rawOffset = objGet(item, "offset");
    const hasBase = isPresent(rawBase);
    const hasBaseParam = isPresent(rawBaseParam);
    const hasOffset = isPresent(rawOffset);

    if (hasBase && hasBaseParam) {
      return { ok: false, message: `invariants[${String(i)}] cannot specify both 'base' and 'base_param'` };
    }
    if (!hasBase && !hasBaseParam) {
      return { ok: false, message: `invariants[${String(i)}] must specify either 'base' or 'base_param'` };
    }
    if (hasBase && hasOffset) {
      return { ok: false, message: `invariants[${String(i)}] cannot specify 'offset' with static 'base'` };
    }

    let baseParam: string | null = null;
    let base: number | null = null;
    if (hasBaseParam) {
      const bp = asString(rawBaseParam);
      if (bp === null || bp.length === 0 || bp.length > 64 || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(bp)) {
        return { ok: false, message: `invariants[${String(i)}].base_param must be a valid parameter identifier` };
      }
      baseParam = bp;
      if (hasOffset) {
        base = asSafeInt(rawOffset);
        if (base === null || base < 0) {
          return { ok: false, message: `invariants[${String(i)}].offset must be a non-negative safe integer` };
        }
      } else {
        base = 0;
      }
    } else {
      base = asSafeInt(rawBase);
      if (base === null || base < 0) {
        return { ok: false, message: `invariants[${String(i)}].base must be a non-negative safe integer` };
      }
    }

    const rawLen = objGet(item, "len");
    const rawLenParam = objGet(item, "len_param");
    const hasLen = isPresent(rawLen);
    const hasLenParam = isPresent(rawLenParam);
    if (hasLen && hasLenParam) {
      return { ok: false, message: `invariants[${String(i)}] cannot specify both 'len' and 'len_param'` };
    }
    if (!hasLen && !hasLenParam) {
      return { ok: false, message: `invariants[${String(i)}] must specify either 'len' or 'len_param'` };
    }

    let lenParam: string | null = null;
    let len = 0;
    if (hasLenParam) {
      const lp = asString(rawLenParam);
      if (lp === null || lp.length === 0 || lp.length > 64 || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(lp)) {
        return { ok: false, message: `invariants[${String(i)}].len_param must be a valid parameter identifier` };
      }
      lenParam = lp;
    } else {
      const lv = asSafeInt(rawLen);
      if (lv === null || lv <= 0) {
        return { ok: false, message: `invariants[${String(i)}].len must be a positive safe integer` };
      }
      len = lv;
    }

    const widthRaw = asSafeInt(objGet(item, "width"));
    if (widthRaw !== 1 && widthRaw !== 2 && widthRaw !== 4 && widthRaw !== 8) {
      return { ok: false, message: `invariants[${String(i)}].width must be 1, 2, 4, or 8` };
    }
    const width: WasmRgWidth = widthRaw;
    if (base % width !== 0 || (lenParam === null && len % width !== 0)) {
      return {
        ok: false,
        message: `invariants[${String(i)}] ${baseParam !== null ? "offset" : "base"} and len must be aligned to width ${String(width)}`,
      };
    }
    if (lenParam === null && !Number.isSafeInteger(base + len)) {
      return { ok: false, message: `invariants[${String(i)}] base + len exceeds safe integer range` };
    }

    const rawMin = objGet(item, "min");
    const rawMax = objGet(item, "max");
    let minVal: U65 | null = null;
    let maxVal: U65 | null = null;
    if (isPresent(rawMin)) {
      const m = parseBoundU65(rawMin, width);
      if (m === null) {
        return { ok: false, message: `invariants[${String(i)}].min must be an unsigned ${String(width * 8)}-bit integer or U65 string` };
      }
      minVal = m;
    }
    if (isPresent(rawMax)) {
      const m = parseBoundU65(rawMax, width);
      if (m === null) {
        return { ok: false, message: `invariants[${String(i)}].max must be an unsigned ${String(width * 8)}-bit integer or U65 string` };
      }
      maxVal = m;
    }
    if (minVal !== null && maxVal !== null && cmpU65(minVal, maxVal) > 0) {
      return { ok: false, message: `invariants[${String(i)}].min exceeds max` };
    }

    const rawMono = objGet(item, "monotonic");
    let monotonic: WasmRgMonotonic = "none";
    if (isPresent(rawMono)) {
      const ms = asString(rawMono);
      if (ms !== "none" && ms !== "nondecreasing" && ms !== "nonincreasing") {
        return { ok: false, message: `invariants[${String(i)}].monotonic must be 'none', 'nondecreasing', or 'nonincreasing'` };
      }
      monotonic = ms;
    }

    if (lenParam === null) {
      const invEnd = base + len;
      for (let prev = 0; prev < invariants.length; prev++) {
        const p = invariants[prev]!;
        if (p.lenParam !== null) continue;
        // Check static overlap when both invariants are static OR share the exact same base_param.
        if (p.baseParam === baseParam) {
          const pEnd = p.base + p.len;
          if (base < pEnd && p.base < invEnd) {
            return {
              ok: false,
              message: `rely-guarantee invariants '${p.name}' and '${name}' overlap in linear memory`,
            };
          }
        }
      }
    }

    const inv: WasmAtomicInvariant = {
      name,
      base,
      baseParam,
      len,
      lenParam,
      width,
      min: minVal,
      max: maxVal,
      monotonic,
    };
    invariants.push(inv);
    invByName.set(name, inv);
  }

  // Optional two-cell relations
  const relations: WasmTwoCellRelation[] = [];
  const referencedInRel = new Set<string>();
  const rawRels = objGet(root, "relations");
  if (isPresent(rawRels)) {
    const relArr = asArr(rawRels);
    if (relArr === null) {
      return { ok: false, message: "rely-guarantee 'relations' must be an array" };
    }
    if (relArr.length > MAX_WASM_RG_RELATIONS) {
      return { ok: false, message: `rely-guarantee spec exceeds maximum of ${String(MAX_WASM_RG_RELATIONS)} relations` };
    }
    const seenRelNames = new Set<string>();
    for (let i = 0; i < relArr.length; i++) {
      const item = asObj(relArr[i] ?? null);
      if (item === null) {
        return { ok: false, message: `relations[${String(i)}] must be an object` };
      }
      for (let j = 0; j < item.keys.length; j++) {
        const k = item.keys[j]!;
        if (!ALLOWED_RG_REL_KEYS.has(k)) {
          return { ok: false, message: `unknown key '${k}' in relations[${String(i)}]` };
        }
      }
      const rName = asString(objGet(item, "name"));
      if (rName === null || rName.length === 0 || rName.length > 64 || !/^[a-zA-Z0-9_.-]+$/.test(rName)) {
        return { ok: false, message: `relations[${String(i)}].name must be a non-empty identifier` };
      }
      if (seenRelNames.has(rName)) {
        return { ok: false, message: `duplicate relation name '${rName}'` };
      }
      seenRelNames.add(rName);

      const kindStr = asString(objGet(item, "kind"));
      if (
        kindStr !== "ule" &&
        kindStr !== "ult" &&
        kindStr !== "diff_ule" &&
        kindStr !== "sum_ule" &&
        kindStr !== "imp_uge"
      ) {
        return {
          ok: false,
          message: `relations[${String(i)}].kind must be 'ule', 'ult', 'diff_ule', 'sum_ule', or 'imp_uge'`,
        };
      }
      const leftName = asString(objGet(item, "left"));
      const rightName = asString(objGet(item, "right"));
      if (leftName === null || rightName === null) {
        return { ok: false, message: `relations[${String(i)}] requires string 'left' and 'right' invariant names` };
      }
      if (leftName === rightName) {
        return { ok: false, message: `relations[${String(i)}] 'left' and 'right' must name two distinct invariants` };
      }
      const leftInv = invByName.get(leftName);
      const rightInv = invByName.get(rightName);
      if (leftInv === undefined) {
        return { ok: false, message: `relations[${String(i)}].left references unknown invariant '${leftName}'` };
      }
      if (rightInv === undefined) {
        return { ok: false, message: `relations[${String(i)}].right references unknown invariant '${rightName}'` };
      }
      if (leftInv.width !== rightInv.width) {
        return {
          ok: false,
          message: `relations[${String(i)}] invariants '${leftName}' (width ${String(leftInv.width)}) and '${rightName}' (width ${String(rightInv.width)}) must have equal width`,
        };
      }
      if (
        leftInv.lenParam !== null ||
        rightInv.lenParam !== null ||
        leftInv.len !== leftInv.width ||
        rightInv.len !== rightInv.width
      ) {
        return {
          ok: false,
          message: `relations[${String(i)}] two-cell relation requires single-cell invariants (static len === width) for '${leftName}' and '${rightName}'`,
        };
      }

      const rawBound = objGet(item, "bound");
      const rawBoundParam = objGet(item, "bound_param");
      const rawGuard = objGet(item, "guard");
      const hasBound = isPresent(rawBound);
      const hasBoundParam = isPresent(rawBoundParam);
      const hasGuard = isPresent(rawGuard);

      let boundVal: U65 | null = null;
      let boundParam: string | null = null;
      let guardVal: U65 | null = null;

      if (kindStr === "ule" || kindStr === "ult") {
        if (hasBound || hasBoundParam || hasGuard) {
          return { ok: false, message: `relations[${String(i)}] kind '${kindStr}' does not accept bound, bound_param, or guard` };
        }
      } else {
        if (hasBound && hasBoundParam) {
          return { ok: false, message: `relations[${String(i)}] cannot specify both 'bound' and 'bound_param'` };
        }
        if (!hasBound && !hasBoundParam) {
          return { ok: false, message: `relations[${String(i)}] kind '${kindStr}' requires 'bound' or 'bound_param'` };
        }
        if (hasBound) {
          const bv = parseBoundU65(rawBound, leftInv.width);
          if (bv === null) {
            return { ok: false, message: `relations[${String(i)}].bound must be an unsigned ${String(leftInv.width * 8)}-bit integer or U65 string` };
          }
          boundVal = bv;
        } else {
          const bp = asString(rawBoundParam);
          if (bp === null || bp.length === 0 || bp.length > 64 || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(bp)) {
            return { ok: false, message: `relations[${String(i)}].bound_param must be a valid parameter identifier` };
          }
          boundParam = bp;
        }
        if (kindStr === "imp_uge") {
          if (hasGuard) {
            const gv = parseBoundU65(rawGuard, leftInv.width);
            if (gv === null) {
              return { ok: false, message: `relations[${String(i)}].guard must be an unsigned ${String(leftInv.width * 8)}-bit integer or U65 string` };
            }
            guardVal = gv;
          } else {
            guardVal = u65FromSafeInt(1);
          }
        } else if (hasGuard) {
          return { ok: false, message: `relations[${String(i)}] kind '${kindStr}' does not accept 'guard'` };
        }
      }

      // Exact U65 static satisfiability check for constant bounds so vacuous two-cell specs fail closed immediately.
      const loL = leftInv.min ?? u65Zero();
      const hiL = leftInv.max ?? maxU65ForWidth(leftInv.width);
      const loR = rightInv.min ?? u65Zero();
      const hiR = rightInv.max ?? maxU65ForWidth(rightInv.width);

      if (kindStr === "ule" && cmpU65(loL, hiR) > 0) {
        return { ok: false, message: `relations[${String(i)}] '${rName}' is unsatisfiable: min(${leftName}) > max(${rightName})` };
      }
      if (kindStr === "ult" && cmpU65(loL, hiR) >= 0) {
        return { ok: false, message: `relations[${String(i)}] '${rName}' is unsatisfiable: min(${leftName}) >= max(${rightName})` };
      }
      if (kindStr === "diff_ule") {
        if (cmpU65(loL, hiR) > 0) {
          return { ok: false, message: `relations[${String(i)}] '${rName}' is unsatisfiable: min(${leftName}) > max(${rightName})` };
        }
        if (boundVal !== null && cmpU65(loR, addU65Exact(hiL, boundVal)) > 0) {
          return { ok: false, message: `relations[${String(i)}] '${rName}' is unsatisfiable: min(${rightName}) > max(${leftName}) + bound` };
        }
      }
      if (kindStr === "sum_ule" && boundVal !== null && cmpU65(addU65Exact(loL, loR), boundVal) > 0) {
        return { ok: false, message: `relations[${String(i)}] '${rName}' is unsatisfiable: min(${leftName}) + min(${rightName}) > bound` };
      }
      if (kindStr === "imp_uge" && boundVal !== null && guardVal !== null && cmpU65(loL, guardVal) >= 0 && cmpU65(hiR, boundVal) < 0) {
        return { ok: false, message: `relations[${String(i)}] '${rName}' is unsatisfiable: min(${leftName}) >= guard while max(${rightName}) < bound` };
      }

      referencedInRel.add(leftName);
      referencedInRel.add(rightName);
      relations.push({
        name: rName,
        kind: kindStr,
        left: leftName,
        right: rightName,
        bound: boundVal,
        boundParam,
        guard: guardVal,
      });
    }
  }

  for (let i = 0; i < invariants.length; i++) {
    const inv = invariants[i]!;
    if (inv.min === null && inv.max === null && inv.monotonic === "none" && !referencedInRel.has(inv.name)) {
      return { ok: false, message: `invariants[${String(i)}] must specify at least one of min, max, monotonic, or participate in a relation` };
    }
  }

  return { ok: true, spec: { schema: WASM_RG_SCHEMA, invariants, relations } };
}

/**
 * Verifies every rely-guarantee atomic invariant can be covered by a declared `atomic_only`
 * region of the `WasmOwnershipSpec` partition (refusing `shared_ro`, `thread_private`, or unowned bytes).
 *
 * - Static invariants (`baseParam === null && lenParam === null`) MUST be statically contained in a
 *   static `atomic_only` ownership region.
 * - Dynamic invariants (`baseParam !== null || lenParam !== null`) MUST either be statically
 *   contained in a dynamic `atomic_only` region sharing the same `base_param` local index (when
 *   `lenParam === null`), OR have at least one declared `atomic_only` ownership region (with exact
 *   containment proved by SMT in `buildRgDynamicSetupObligations`).
 */
export function validateRgInvariantsAgainstOwnership(
  rg: WasmRelyGuaranteeSpec,
  ownership: WasmOwnershipSpec,
  resolvedEnv?: WasmRgResolvedEnv | null,
): { readonly ok: true } | { readonly ok: false; readonly message: string } {
  let hasAnyAtomicOnly = false;
  for (let j = 0; j < ownership.regions.length; j++) {
    if (ownership.regions[j]!.kind === "atomic_only") {
      hasAnyAtomicOnly = true;
      break;
    }
  }
  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    if (inv.baseParam === null && inv.lenParam === null) {
      const invEnd = inv.base + inv.len;
      let covered = false;
      for (let j = 0; j < ownership.regions.length; j++) {
        const reg = ownership.regions[j]!;
        if (reg.kind !== "atomic_only" || reg.baseParam !== undefined) continue;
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
    } else {
      const localIdx = resolvedEnv?.invBaseLocalIdx.get(inv.name) ?? null;
      let coveredBySameParam = false;
      if (inv.baseParam !== null && inv.lenParam === null && localIdx !== null) {
        const invEnd = inv.base + inv.len;
        for (let j = 0; j < ownership.regions.length; j++) {
          const reg = ownership.regions[j]!;
          if (reg.kind !== "atomic_only" || reg.baseParam !== localIdx) continue;
          if (inv.base >= reg.base && invEnd <= reg.base + reg.size) {
            coveredBySameParam = true;
            break;
          }
        }
      }
      if (!coveredBySameParam && !hasAnyAtomicOnly) {
        return {
          ok: false,
          message: `dynamic rely-guarantee invariant '${inv.name}' is not contained within any declared atomic_only ownership region`,
        };
      }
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

function bvU65Hex(u: U65, bits: WasmRgBits): string {
  if (bits === 8) return "#x" + (u.lo & 0xff).toString(16).padStart(2, "0");
  if (bits === 16) return "#x" + (u.lo & 0xffff).toString(16).padStart(4, "0");
  if (bits === 32) return "#x" + (u.lo >>> 0).toString(16).padStart(8, "0");
  return "#x" + (u.hi >>> 0).toString(16).padStart(8, "0") + (u.lo >>> 0).toString(16).padStart(8, "0");
}

/**
 * Exact non-wrapping address constant: 64-bit for wasm32 (so exclusive end `2^32` is
 * `#x0000000100000000` and never wraps to 0), 65-bit for wasm64 (`(concat #b0 #x...)`).
 */
function bvConstWide(v: number, isMemory64: boolean): string {
  const hex64 = bvConstHex(v, 64);
  return isMemory64 ? `(concat #b0 ${hex64})` : hex64;
}

function bvU65Wide(u: U65, isMemory64: boolean): string {
  const hex64 =
    "#x" +
    (u.hi >>> 0).toString(16).padStart(8, "0") +
    (u.lo >>> 0).toString(16).padStart(8, "0");
  return isMemory64 ? `(concat ${u.bit64 !== 0 ? "#b1" : "#b0"} ${hex64})` : hex64;
}

/** Zero-extends a 32-bit wasm32 address to 64 bits, or a 64-bit wasm64 address to 65 bits. */
function zextAddrWide(addrExpr: string, isMemory64: boolean): string {
  return isMemory64 ? `(concat #b0 ${addrExpr})` : `((_ zero_extend 32) ${addrExpr})`;
}

/** Resolves an invariant's exact non-wrapping wide start/end address range `[rStart, rEnd)`. */
function invWideRange(
  inv: WasmAtomicInvariant,
  isMemory64: boolean,
  resolvedEnv?: WasmRgResolvedEnv | null,
): { readonly start: string; readonly end: string } | null {
  if (inv.baseParam === null && inv.lenParam === null) {
    return {
      start: bvConstWide(inv.base, isMemory64),
      end: bvConstWide(inv.base + inv.len, isMemory64),
    };
  }
  let start: string;
  if (inv.baseParam === null) {
    start = bvConstWide(inv.base, isMemory64);
  } else {
    const baseExpr = resolvedEnv?.invBaseExpr.get(inv.name) ?? null;
    if (baseExpr === null) return null;
    const bWide = zextAddrWide(baseExpr, isMemory64);
    start = inv.base === 0 ? bWide : `(bvadd ${bWide} ${bvConstWide(inv.base, isMemory64)})`;
  }
  if (inv.lenParam === null) {
    if (inv.baseParam === null) {
      return { start, end: bvConstWide(inv.base + inv.len, isMemory64) };
    }
    const baseExpr = resolvedEnv?.invBaseExpr.get(inv.name) as string;
    const bWide = zextAddrWide(baseExpr, isMemory64);
    return { start, end: `(bvadd ${bWide} ${bvConstWide(inv.base + inv.len, isMemory64)})` };
  }
  const lenExpr = resolvedEnv?.invLenExpr.get(inv.name) ?? null;
  if (lenExpr === null) return null;
  const lenWide = zextAddrWide(lenExpr, isMemory64);
  return { start, end: `(bvadd ${start} ${lenWide})` };
}

/** Exact non-wrapping byte-range overlap predicate: `[addr, addr + nb) ∩ [rStart, rEnd) ≠ ∅`. */
function rangesOverlapCondWide(
  addrExpr: string,
  nb: number,
  rStart: string,
  rEnd: string,
  isMemory64: boolean,
): string {
  const aStart = zextAddrWide(addrExpr, isMemory64);
  const aEnd = `(bvadd ${aStart} ${bvConstWide(nb, isMemory64)})`;
  return `(and (bvult ${aStart} ${rEnd}) (bvult ${rStart} ${aEnd}))`;
}

/** Exact non-wrapping byte-range containment predicate: `[addr, addr + nb) ⊆ [rStart, rEnd)`. */
function rangeContainedCondWide(
  addrExpr: string,
  nb: number,
  rStart: string,
  rEnd: string,
  isMemory64: boolean,
): string {
  const aStart = zextAddrWide(addrExpr, isMemory64);
  const aEnd = `(bvadd ${aStart} ${bvConstWide(nb, isMemory64)})`;
  return `(and (bvuge ${aStart} ${rStart}) (bvule ${aEnd} ${rEnd}))`;
}

function relationBoundExpr(
  rel: WasmTwoCellRelation,
  bits: WasmRgBits,
  resolvedEnv?: WasmRgResolvedEnv | null,
): string | null {
  if (rel.boundParam !== null) {
    return resolvedEnv?.relBoundExpr.get(rel.name) ?? null;
  }
  if (rel.bound !== null) {
    return bvU65Hex(rel.bound, bits);
  }
  return null;
}

/** Builds the exact non-wrapping SMT predicate `R(leftExpr, rightExpr)` for a two-cell relation. */
function buildTwoCellPred(
  rel: WasmTwoCellRelation,
  bits: WasmRgBits,
  leftExpr: string,
  rightExpr: string,
  resolvedEnv?: WasmRgResolvedEnv | null,
): string | null {
  if (rel.kind === "ule") {
    return `(bvule ${leftExpr} ${rightExpr})`;
  }
  if (rel.kind === "ult") {
    return `(bvult ${leftExpr} ${rightExpr})`;
  }
  const kExpr = relationBoundExpr(rel, bits, resolvedEnv);
  if (kExpr === null) return null;
  if (rel.kind === "diff_ule") {
    return `(and (bvule ${leftExpr} ${rightExpr}) (bvule (bvsub ${rightExpr} ${leftExpr}) ${kExpr}))`;
  }
  if (rel.kind === "sum_ule") {
    return `(bvule (bvadd ((_ zero_extend 1) ${leftExpr}) ((_ zero_extend 1) ${rightExpr})) ((_ zero_extend 1) ${kExpr}))`;
  }
  // imp_uge: (left >= guard) => (right >= bound)
  const gExpr = bvU65Hex(rel.guard ?? u65FromSafeInt(1), bits);
  return `(=> (bvuge ${leftExpr} ${gExpr}) (bvuge ${rightExpr} ${kExpr}))`;
}

function findInvariantByName(rg: WasmRelyGuaranteeSpec, name: string): WasmAtomicInvariant | null {
  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    if (inv.name === name) return inv;
  }
  return null;
}

function singleCellBoundsCond(valExpr: string, inv: WasmAtomicInvariant, bits: WasmRgBits): string | null {
  const conds: string[] = [];
  if (inv.min !== null) conds.push(`(bvuge ${valExpr} ${bvU65Hex(inv.min, bits)})`);
  if (inv.max !== null) conds.push(`(bvule ${valExpr} ${bvU65Hex(inv.max, bits)})`);
  if (conds.length === 0) return null;
  return conds.length === 1 ? conds[0]! : `(and ${conds.join(" ")})`;
}

/**
 * Builds universal SMT setup proof obligations (checked under `preAsserts` in a dedicated VC)
 * for dynamic-base ownership regions, dynamic `base_param`/`len_param` RG invariants, pairwise
 * non-overlap of dynamic invariants/regions, non-truncation of 1B/2B `bound_param`s, and
 * universal satisfiability of dynamic `bound_param` two-cell relations.
 */
export function buildRgDynamicSetupObligations(
  rg: WasmRelyGuaranteeSpec | null,
  ownership: WasmOwnershipSpec,
  resolvedEnv: WasmRgResolvedEnv | null,
  entryParamExprs: readonly (string | null)[],
  memBytes: number | U65,
  isMemory64: boolean,
): { readonly ok: true; readonly obligations: readonly string[] } | { readonly ok: false; readonly message: string } {
  const obligations: string[] = [];
  const memBytesWide = typeof memBytes === "number" ? bvConstWide(memBytes, isMemory64) : bvU65Wide(memBytes, isMemory64);
  const addrBits: 32 | 64 = isMemory64 ? 64 : 32;

  // Compute exact non-wrapping wide ranges for all ownership regions.
  const regRanges: { readonly reg: (typeof ownership.regions)[number]; readonly start: string; readonly end: string }[] = [];
  for (let i = 0; i < ownership.regions.length; i++) {
    const reg = ownership.regions[i]!;
    if (reg.baseParam === undefined) {
      regRanges.push({
        reg,
        start: bvConstWide(reg.base, isMemory64),
        end: bvConstWide(reg.base + reg.size, isMemory64),
      });
    } else {
      const pExpr = reg.baseParam < entryParamExprs.length ? (entryParamExprs[reg.baseParam] ?? null) : null;
      if (pExpr === null) {
        return { ok: false, message: `dynamic ownership region '${reg.name}' references unavailable base_param ${String(reg.baseParam)}` };
      }
      const pWide = zextAddrWide(pExpr, isMemory64);
      const start = reg.base === 0 ? pWide : `(bvadd ${pWide} ${bvConstWide(reg.base, isMemory64)})`;
      const end = `(bvadd ${pWide} ${bvConstWide(reg.base + reg.size, isMemory64)})`;
      regRanges.push({ reg, start, end });
      obligations.push(`(bvule ${start} ${end})`);
      obligations.push(`(bvule ${end} ${memBytesWide})`);
      if (reg.kind === "thread_private") {
        const teamBytes = ownership.maxThreads * (reg.stride ?? 0);
        obligations.push(`(bvule (bvadd ${start} ${bvConstWide(teamBytes, isMemory64)}) ${end})`);
      }
    }
  }
  // Pairwise disjointness involving any dynamic ownership region (static pairs and same-param pairs already checked).
  for (let i = 0; i < regRanges.length; i++) {
    for (let j = i + 1; j < regRanges.length; j++) {
      const a = regRanges[i]!;
      const b = regRanges[j]!;
      if (a.reg.baseParam === b.reg.baseParam) continue;
      obligations.push(`(not (and (bvult ${a.start} ${b.end}) (bvult ${b.start} ${a.end})))`);
    }
  }

  if (rg === null) {
    return { ok: true, obligations };
  }

  // Dynamic `base_param` / `len_param` RG invariant alignment, positivity, non-wrap, memory bounds, and atomic_only containment.
  const invRanges: { readonly inv: WasmAtomicInvariant; readonly start: string; readonly end: string }[] = [];
  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    const rng = invWideRange(inv, isMemory64, resolvedEnv);
    if (rng === null) {
      return { ok: false, message: `could not resolve dynamic range for rely-guarantee invariant '${inv.name}'` };
    }
    invRanges.push({ inv, start: rng.start, end: rng.end });

    const isDynamic = inv.baseParam !== null || inv.lenParam !== null;
    if (isDynamic) {
      if (inv.baseParam !== null) {
        const baseExpr = resolvedEnv?.invBaseExpr.get(inv.name) ?? null;
        if (baseExpr === null) {
          return { ok: false, message: `missing resolved base expression for rely-guarantee invariant '${inv.name}'` };
        }
        if (inv.width > 1) {
          obligations.push(
            `(= (bvand ${baseExpr} ${bvConstHex(inv.width - 1, addrBits)}) ${bvConstHex(0, addrBits)})`,
          );
        }
      }
      if (inv.lenParam !== null) {
        const lenExpr = resolvedEnv?.invLenExpr.get(inv.name) ?? null;
        if (lenExpr === null) {
          return { ok: false, message: `missing resolved len expression for rely-guarantee invariant '${inv.name}'` };
        }
        // Dynamic len must be strictly positive and aligned to invariant width.
        obligations.push(`(bvugt ${lenExpr} ${bvConstHex(0, addrBits)})`);
        if (inv.width > 1) {
          obligations.push(
            `(= (bvand ${lenExpr} ${bvConstHex(inv.width - 1, addrBits)}) ${bvConstHex(0, addrBits)})`,
          );
        }
      }
      // Non-wrapping linear memory bounds: start <= end <= memBytes (for wasm64, ensure no 65-bit wrap of start + len).
      obligations.push(`(bvule ${rng.start} ${rng.end})`);
      obligations.push(`(bvule ${rng.end} ${memBytesWide})`);

      // Containment in at least one declared `atomic_only` ownership region.
      const localIdx = resolvedEnv?.invBaseLocalIdx.get(inv.name) ?? null;
      let staticallyCovered = false;
      const atomicContainClauses: string[] = [];
      for (let j = 0; j < regRanges.length; j++) {
        const rr = regRanges[j]!;
        if (rr.reg.kind !== "atomic_only") continue;
        if (
          inv.baseParam !== null &&
          inv.lenParam === null &&
          localIdx !== null &&
          rr.reg.baseParam === localIdx &&
          inv.base >= rr.reg.base &&
          inv.base + inv.len <= rr.reg.base + rr.reg.size
        ) {
          staticallyCovered = true;
          break;
        }
        atomicContainClauses.push(`(and (bvuge ${rng.start} ${rr.start}) (bvule ${rng.end} ${rr.end}))`);
      }
      if (!staticallyCovered) {
        if (atomicContainClauses.length === 0) {
          return { ok: false, message: `no atomic_only ownership region available for dynamic invariant '${inv.name}'` };
        }
        obligations.push(
          atomicContainClauses.length === 1
            ? atomicContainClauses[0]!
            : `(or ${atomicContainClauses.join(" ")})`,
        );
      }
    }
  }

  // Pairwise non-overlap for every pair of RG invariants not already statically proved disjoint.
  for (let i = 0; i < invRanges.length; i++) {
    for (let j = i + 1; j < invRanges.length; j++) {
      const a = invRanges[i]!;
      const b = invRanges[j]!;
      const staticallyChecked =
        a.inv.lenParam === null && b.inv.lenParam === null && a.inv.baseParam === b.inv.baseParam;
      if (staticallyChecked) continue;
      obligations.push(`(not (and (bvult ${a.start} ${b.end}) (bvult ${b.start} ${a.end})))`);
    }
  }

  // Universal non-truncation and exact joint satisfiability for dynamic `bound_param` two-cell relations.
  // First verify every narrowed 1B/2B `bound_param` fits without silent truncation.
  const dynamicRelIndices = new Set<number>();
  for (let i = 0; i < rg.relations.length; i++) {
    const rel = rg.relations[i]!;
    if (rel.boundParam === null) continue;
    dynamicRelIndices.add(i);
    const leftInv = findInvariantByName(rg, rel.left);
    const rightInv = findInvariantByName(rg, rel.right);
    if (leftInv === null || rightInv === null) {
      return { ok: false, message: `relation '${rel.name}' references missing invariant` };
    }
    const bits = widthToBits(leftInv.width);
    const kExpr = relationBoundExpr(rel, bits, resolvedEnv);
    if (kExpr === null) {
      return { ok: false, message: `could not resolve bound_param '${rel.boundParam}' for relation '${rel.name}'` };
    }
    // For 1B/2B relations whose Wasm param is i32, prove the raw param fits without silent truncation.
    const rawExpr = resolvedEnv?.relBoundRawExpr.get(rel.name) ?? null;
    const rawBits = resolvedEnv?.relBoundRawBits.get(rel.name) ?? null;
    if (rawExpr !== null && rawBits !== null && bits < rawBits) {
      const maxNarrow = bits === 8 ? 0xff : 0xffff;
      obligations.push(`(bvule ${rawExpr} ${bvConstHex(maxNarrow, rawBits)})`);
    }
  }

  // Group relations into connected components over shared cells; for every component containing
  // at least one dynamic `bound_param` relation, require exact joint satisfiability across ALL
  // cells and ALL relations (both static and dynamic) in that component for every permitted input:
  //   (exists ((c_0 (_ BitVec W0)) ...) (and <single-cell bounds> <all component relations>))
  // (Components with only constant bounds do not depend on input params and are checked once in vc_non_vacuity.)
  if (dynamicRelIndices.size > 0) {
    const relVisited = new Set<number>();
    for (let seed = 0; seed < rg.relations.length; seed++) {
      if (!dynamicRelIndices.has(seed) || relVisited.has(seed)) continue;
      const compRels: number[] = [];
      const compCells = new Set<string>();
      const cellQueue: string[] = [];
      const addRel = (rIdx: number): void => {
        if (relVisited.has(rIdx)) return;
        relVisited.add(rIdx);
        compRels.push(rIdx);
        const r = rg.relations[rIdx]!;
        if (!compCells.has(r.left)) {
          compCells.add(r.left);
          cellQueue.push(r.left);
        }
        if (!compCells.has(r.right)) {
          compCells.add(r.right);
          cellQueue.push(r.right);
        }
      };
      addRel(seed);
      let qHead = 0;
      while (qHead < cellQueue.length) {
        const cellName = cellQueue[qHead++] as string;
        for (let ri = 0; ri < rg.relations.length; ri++) {
          if (relVisited.has(ri)) continue;
          const r = rg.relations[ri]!;
          if (r.left === cellName || r.right === cellName) {
            addRel(ri);
          }
        }
      }

      const binders: string[] = [];
      const bodyClauses: string[] = [];
      const symByCell = new Map<string, string>();
      for (let ci = 0; ci < rg.invariants.length; ci++) {
        const inv = rg.invariants[ci]!;
        if (!compCells.has(inv.name)) continue;
        const sym = `w_rg_js_${String(ci)}`;
        const bits = widthToBits(inv.width);
        binders.push(`(${sym} (_ BitVec ${String(bits)}))`);
        symByCell.set(inv.name, sym);
        const bnd = singleCellBoundsCond(sym, inv, bits);
        if (bnd !== null) bodyClauses.push(bnd);
      }
      for (let k = 0; k < compRels.length; k++) {
        const rel = rg.relations[compRels[k] as number]!;
        const leftInv = findInvariantByName(rg, rel.left);
        const lSym = symByCell.get(rel.left);
        const rSym = symByCell.get(rel.right);
        if (leftInv === null || lSym === undefined || rSym === undefined) {
          return { ok: false, message: `relation '${rel.name}' references missing invariant` };
        }
        const bits = widthToBits(leftInv.width);
        const pred = buildTwoCellPred(rel, bits, lSym, rSym, resolvedEnv);
        if (pred === null) {
          return { ok: false, message: `could not build joint-satisfiability predicate for relation '${rel.name}'` };
        }
        bodyClauses.push(pred);
      }
      const bodyFormula = bodyClauses.length === 1 ? bodyClauses[0]! : `(and ${bodyClauses.join(" ")})`;
      obligations.push(`(exists (${binders.join(" ")}) ${bodyFormula})`);
    }
  }

  return { ok: true, obligations };
}

/**
 * Builds SMT declarations and assertions for `vc_non_vacuity` proving that there exists an initial
 * assignment to all cells referenced by `rg.relations` satisfying every single-cell `[min, max]`
 * bound and every two-cell relation simultaneously.
 */
export function buildRgRelationsNonVacuityChecks(
  rg: WasmRelyGuaranteeSpec,
  resolvedEnv?: WasmRgResolvedEnv | null,
): { readonly ok: true; readonly decls: readonly string[]; readonly asserts: readonly string[] } | { readonly ok: false; readonly message: string } {
  if (rg.relations.length === 0) return { ok: true, decls: [], asserts: [] };
  const decls: string[] = [];
  const asserts: string[] = [];
  const symByName = new Map<string, string>();

  const ensureSym = (inv: WasmAtomicInvariant, idx: number): string => {
    const existing = symByName.get(inv.name);
    if (existing !== undefined) return existing;
    const sym = `w_rg_init_${String(idx)}`;
    const bits = widthToBits(inv.width);
    decls.push(`(declare-const ${sym} (_ BitVec ${String(bits)}))`);
    const bnd = singleCellBoundsCond(sym, inv, bits);
    if (bnd !== null) asserts.push(bnd);
    symByName.set(inv.name, sym);
    return sym;
  };

  for (let i = 0; i < rg.relations.length; i++) {
    const rel = rg.relations[i]!;
    const leftInv = findInvariantByName(rg, rel.left);
    const rightInv = findInvariantByName(rg, rel.right);
    if (leftInv === null || rightInv === null) {
      return { ok: false, message: `relation '${rel.name}' references missing invariant` };
    }
    const lIdx = rg.invariants.indexOf(leftInv);
    const rIdx = rg.invariants.indexOf(rightInv);
    const lSym = ensureSym(leftInv, lIdx);
    const rSym = ensureSym(rightInv, rIdx);
    const bits = widthToBits(leftInv.width);
    const pred = buildTwoCellPred(rel, bits, lSym, rSym, resolvedEnv);
    if (pred === null) {
      return { ok: false, message: `could not build non-vacuity predicate for relation '${rel.name}'` };
    }
    asserts.push(pred);
  }
  return { ok: true, decls, asserts };
}

/**
 * Builds the SMT rely assumption on a freshly read atomic value `valExpr` of byte width `nb`:
 * 1. Single-cell `[min, max]` bounds for every invariant matching `nb` (`1 | 2 | 4 | 8`).
 * 2. Single-cell projections of two-cell relations (consequences of `∃ partner. I_partner ∧ R`).
 * 3. Same-cell monotonicity rely against prior observations for single-cell invariants.
 * 4. Monotonicity-justified two-cell relational rely against prior observations in SC order.
 */
export function buildRgRelyAssumption(
  addrExpr: string,
  nb: number,
  valExpr: string,
  rg: WasmRelyGuaranteeSpec,
  isMemory64: boolean,
  resolvedEnv?: WasmRgResolvedEnv | null,
  priorObs?: readonly WasmRgObservation[] | null,
): string | null {
  if (nb !== 1 && nb !== 2 && nb !== 4 && nb !== 8) return null;
  const bits = widthToBits(nb);
  const clauses: string[] = [];
  const obs = priorObs ?? [];

  // 1 & 3: Single-cell bounds + same-cell monotonicity against prior observations.
  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    if (inv.width !== nb) continue;
    const rng = invWideRange(inv, isMemory64, resolvedEnv);
    if (rng === null) continue;
    const containedNow = rangeContainedCondWide(addrExpr, nb, rng.start, rng.end, isMemory64);
    const bnd = singleCellBoundsCond(valExpr, inv, bits);
    if (bnd !== null) {
      clauses.push(`(=> ${containedNow} ${bnd})`);
    }
    if (inv.lenParam === null && inv.len === inv.width && inv.monotonic !== "none" && obs.length > 0) {
      for (let oi = 0; oi < obs.length; oi++) {
        const o = obs[oi]!;
        if (o.nb !== nb) continue;
        const containedPrev = rangeContainedCondWide(o.addrExpr, nb, rng.start, rng.end, isMemory64);
        const cmp =
          inv.monotonic === "nondecreasing"
            ? `(bvuge ${valExpr} ${o.valExpr})`
            : `(bvule ${valExpr} ${o.valExpr})`;
        clauses.push(`(=> (and ${containedNow} ${containedPrev}) ${cmp})`);
      }
    }
  }

  // 2 & 4: Two-cell relation single-cell projections + stability-justified cross-observation rely.
  for (let i = 0; i < rg.relations.length; i++) {
    const rel = rg.relations[i]!;
    const leftInv = findInvariantByName(rg, rel.left);
    const rightInv = findInvariantByName(rg, rel.right);
    if (leftInv === null || rightInv === null || leftInv.width !== nb) continue;
    const rngL = invWideRange(leftInv, isMemory64, resolvedEnv);
    const rngR = invWideRange(rightInv, isMemory64, resolvedEnv);
    if (rngL === null || rngR === null) continue;

    const isLNow = rangeContainedCondWide(addrExpr, nb, rngL.start, rngL.end, isMemory64);
    const isRNow = rangeContainedCondWide(addrExpr, nb, rngR.start, rngR.end, isMemory64);
    const kExpr = relationBoundExpr(rel, bits, resolvedEnv);

    // 2. Single-cell projections of `∃ partner. I_partner ∧ R`:
    if (rel.kind === "ule") {
      if (rightInv.max !== null) clauses.push(`(=> ${isLNow} (bvule ${valExpr} ${bvU65Hex(rightInv.max, bits)}))`);
      if (leftInv.min !== null) clauses.push(`(=> ${isRNow} (bvuge ${valExpr} ${bvU65Hex(leftInv.min, bits)}))`);
    } else if (rel.kind === "ult") {
      if (rightInv.max !== null) clauses.push(`(=> ${isLNow} (bvult ${valExpr} ${bvU65Hex(rightInv.max, bits)}))`);
      if (leftInv.min !== null) clauses.push(`(=> ${isRNow} (bvugt ${valExpr} ${bvU65Hex(leftInv.min, bits)}))`);
    } else if (rel.kind === "diff_ule" && kExpr !== null) {
      if (rightInv.max !== null) clauses.push(`(=> ${isLNow} (bvule ${valExpr} ${bvU65Hex(rightInv.max, bits)}))`);
      if (leftInv.min !== null) clauses.push(`(=> ${isRNow} (bvuge ${valExpr} ${bvU65Hex(leftInv.min, bits)}))`);
      if (leftInv.max !== null) {
        clauses.push(
          `(=> ${isRNow} (bvule ((_ zero_extend 1) ${valExpr}) (bvadd ((_ zero_extend 1) ${bvU65Hex(leftInv.max, bits)}) ((_ zero_extend 1) ${kExpr}))))`,
        );
      }
    } else if (rel.kind === "sum_ule" && kExpr !== null) {
      clauses.push(
        `(=> ${isLNow} (bvule (bvadd ((_ zero_extend 1) ${valExpr}) ((_ zero_extend 1) ${bvU65Hex(rightInv.min ?? u65Zero(), bits)})) ((_ zero_extend 1) ${kExpr})))`,
      );
      clauses.push(
        `(=> ${isRNow} (bvule (bvadd ((_ zero_extend 1) ${bvU65Hex(leftInv.min ?? u65Zero(), bits)}) ((_ zero_extend 1) ${valExpr})) ((_ zero_extend 1) ${kExpr})))`,
      );
    } else if (rel.kind === "imp_uge" && kExpr !== null && rightInv.max !== null) {
      const gExpr = bvU65Hex(rel.guard ?? u65FromSafeInt(1), bits);
      clauses.push(
        `(=> (and ${isLNow} (bvult ${bvU65Hex(rightInv.max, bits)} ${kExpr})) (bvult ${valExpr} ${gExpr}))`,
      );
    }

    // 4. Cross-observation two-cell rely (STRICTLY gated on partner monotonicity stability in SC order!).
    for (let oi = 0; oi < obs.length; oi++) {
      const o = obs[oi]!;
      if (o.nb !== nb) continue;
      const isLPrev = rangeContainedCondWide(o.addrExpr, nb, rngL.start, rngL.end, isMemory64);
      const isRPrev = rangeContainedCondWide(o.addrExpr, nb, rngR.start, rngR.end, isMemory64);

      if (rel.kind === "ule") {
        if (rightInv.monotonic === "nondecreasing") {
          clauses.push(`(=> (and ${isLPrev} ${isRNow}) (bvule ${o.valExpr} ${valExpr}))`);
        }
        if (leftInv.monotonic === "nonincreasing") {
          clauses.push(`(=> (and ${isRPrev} ${isLNow}) (bvule ${valExpr} ${o.valExpr}))`);
        }
      } else if (rel.kind === "ult") {
        if (rightInv.monotonic === "nondecreasing") {
          clauses.push(`(=> (and ${isLPrev} ${isRNow}) (bvult ${o.valExpr} ${valExpr}))`);
        }
        if (leftInv.monotonic === "nonincreasing") {
          clauses.push(`(=> (and ${isRPrev} ${isLNow}) (bvult ${valExpr} ${o.valExpr}))`);
        }
      } else if (rel.kind === "diff_ule" && kExpr !== null) {
        if (rightInv.monotonic === "nondecreasing") {
          clauses.push(`(=> (and ${isLPrev} ${isRNow}) (bvule ${o.valExpr} ${valExpr}))`);
        }
        if (leftInv.monotonic === "nonincreasing") {
          clauses.push(`(=> (and ${isRPrev} ${isLNow}) (bvule ${valExpr} ${o.valExpr}))`);
        }
        if (leftInv.monotonic === "nondecreasing") {
          clauses.push(
            `(=> (and ${isRPrev} ${isLNow}) (bvule ((_ zero_extend 1) ${o.valExpr}) (bvadd ((_ zero_extend 1) ${valExpr}) ((_ zero_extend 1) ${kExpr}))))`,
          );
        }
        if (rightInv.monotonic === "nonincreasing") {
          clauses.push(
            `(=> (and ${isLPrev} ${isRNow}) (bvule ((_ zero_extend 1) ${valExpr}) (bvadd ((_ zero_extend 1) ${o.valExpr}) ((_ zero_extend 1) ${kExpr}))))`,
          );
        }
      } else if (rel.kind === "sum_ule" && kExpr !== null) {
        if (leftInv.monotonic === "nonincreasing") {
          clauses.push(
            `(=> (and ${isRPrev} ${isLNow}) (bvule (bvadd ((_ zero_extend 1) ${valExpr}) ((_ zero_extend 1) ${o.valExpr})) ((_ zero_extend 1) ${kExpr})))`,
          );
        }
        if (rightInv.monotonic === "nonincreasing") {
          clauses.push(
            `(=> (and ${isLPrev} ${isRNow}) (bvule (bvadd ((_ zero_extend 1) ${o.valExpr}) ((_ zero_extend 1) ${valExpr})) ((_ zero_extend 1) ${kExpr})))`,
          );
        }
      } else if (rel.kind === "imp_uge" && kExpr !== null) {
        const gExpr = bvU65Hex(rel.guard ?? u65FromSafeInt(1), bits);
        if (rightInv.monotonic === "nondecreasing") {
          clauses.push(
            `(=> (and ${isLPrev} ${isRNow} (bvuge ${o.valExpr} ${gExpr})) (bvuge ${valExpr} ${kExpr}))`,
          );
        }
        if (leftInv.monotonic === "nonincreasing") {
          clauses.push(
            `(=> (and ${isRPrev} ${isLNow} (bvult ${o.valExpr} ${kExpr})) (bvult ${valExpr} ${gExpr}))`,
          );
        }
      }
    }
  }

  if (clauses.length === 0) return null;
  return clauses.length === 1 ? clauses[0]! : `(and ${clauses.join(" ")})`;
}

/**
 * Builds the SMT guarantee obligation that an atomic write / RMW / cmpxchg of byte width `nb`
 * (`1 | 2 | 4 | 8`) at `addrExpr` must prove against EVERY single-cell invariant AND EVERY
 * two-cell relation using exact non-wrapping byte-range overlap (`[addr, addr + nb) ∩ [rStart, rEnd) ≠ ∅`):
 * - Any overlapping write of mismatched width (narrower OR wider) is forbidden (`(not overlap)`).
 * - Any overlapping matching-width write must lie completely inside `[rStart, rEnd)`
 *   (no boundary-straddling writes) and preserve `[min, max]` and monotonicity.
 * - For every two-cell relation involving a written cell `X`, introduces a fresh universally-
 *   quantified (skolemized) concurrent partner value `y_cur` constrained ONLY by `I_partner(y_cur)`,
 *   pre-step `R(oldVal, y_cur)` (for atomic RMW/cmpxchg), and stability-justified prior observations
 *   of the partner cell (ONLY when partner is `nondecreasing` or `nonincreasing`), and requires
 *   `R(newVal, y_cur)` to hold for ALL such `y_cur`.
 */
export function buildRgGuaranteeObligation(
  addrExpr: string,
  nb: number,
  oldValExpr: string | null,
  newValExpr: string,
  rg: WasmRelyGuaranteeSpec,
  isMemory64: boolean,
  resolvedEnv?: WasmRgResolvedEnv | null,
  priorObs?: readonly WasmRgObservation[] | null,
  allocPartnerSym?: ((bits: WasmRgBits, tag: string) => string | null) | null,
): { readonly ok: true; readonly formula: string | null } | { readonly ok: false; readonly message: string } {
  if (rg.invariants.length === 0) return { ok: true, formula: null };
  const clauses: string[] = [];
  const obs = priorObs ?? [];

  for (let i = 0; i < rg.invariants.length; i++) {
    const inv = rg.invariants[i]!;
    const rng = invWideRange(inv, isMemory64, resolvedEnv);
    if (rng === null) {
      return { ok: false, message: `could not resolve dynamic range for invariant '${inv.name}'` };
    }
    const overlaps = rangesOverlapCondWide(addrExpr, nb, rng.start, rng.end, isMemory64);
    if (inv.width !== nb) {
      // Any narrower OR wider atomic write whose byte range overlaps this invariant is unsafe!
      clauses.push(`(not ${overlaps})`);
      continue;
    }
    const bits = widthToBits(inv.width);
    const contained = rangeContainedCondWide(addrExpr, nb, rng.start, rng.end, isMemory64);
    const conds: string[] = [contained];
    if (inv.min !== null) conds.push(`(bvuge ${newValExpr} ${bvU65Hex(inv.min, bits)})`);
    if (inv.max !== null) conds.push(`(bvule ${newValExpr} ${bvU65Hex(inv.max, bits)})`);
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

  // Two-cell relational guarantees (mismatched-width overlaps already forbidden above).
  if (rg.relations.length > 0 && (nb === 1 || nb === 2 || nb === 4 || nb === 8)) {
    const bits = widthToBits(nb);
    for (let i = 0; i < rg.relations.length; i++) {
      const rel = rg.relations[i]!;
      const leftInv = findInvariantByName(rg, rel.left);
      const rightInv = findInvariantByName(rg, rel.right);
      if (leftInv === null || rightInv === null) {
        return { ok: false, message: `relation '${rel.name}' references missing invariant` };
      }
      if (leftInv.width !== nb) continue;
      const rngL = invWideRange(leftInv, isMemory64, resolvedEnv);
      const rngR = invWideRange(rightInv, isMemory64, resolvedEnv);
      if (rngL === null || rngR === null) {
        return { ok: false, message: `could not resolve dynamic base for relation '${rel.name}'` };
      }

      const buildSideGuarantee = (side: "left" | "right"): { ok: true; clause: string } | { ok: false; message: string } => {
        const selfRng = side === "left" ? rngL : rngR;
        const partnerInv = side === "left" ? rightInv : leftInv;
        const partnerRng = side === "left" ? rngR : rngL;

        if (allocPartnerSym === undefined || allocPartnerSym === null) {
          return { ok: false, message: `two-cell guarantee for relation '${rel.name}' requires partner symbol allocator` };
        }
        const partnerSym = allocPartnerSym(bits, `rg_${String(i)}_${side}`);
        if (partnerSym === null) {
          return { ok: false, message: `wasm rely-guarantee term size budget exceeded for relation '${rel.name}'` };
        }

        const selfContained = rangeContainedCondWide(addrExpr, nb, selfRng.start, selfRng.end, isMemory64);
        const hyps: string[] = [selfContained];

        // 1. Single-cell bounds on concurrent partner cell at linearization instant.
        const partnerBnd = singleCellBoundsCond(partnerSym, partnerInv, bits);
        if (partnerBnd !== null) hyps.push(partnerBnd);

        // 2. Pre-step two-cell invariant at the exact same SC linearization point (ONLY for RMW/cmpxchg!).
        if (oldValExpr !== null) {
          const preRel =
            side === "left"
              ? buildTwoCellPred(rel, bits, oldValExpr, partnerSym, resolvedEnv)
              : buildTwoCellPred(rel, bits, partnerSym, oldValExpr, resolvedEnv);
          if (preRel === null) {
            return { ok: false, message: `could not build pre-step predicate for relation '${rel.name}'` };
          }
          hyps.push(preRel);
        }

        // 3. Stability-justified bounds on partner from prior observations along this thread's path.
        if (partnerInv.monotonic !== "none" && obs.length > 0) {
          for (let oi = 0; oi < obs.length; oi++) {
            const o = obs[oi]!;
            if (o.nb !== nb) continue;
            const obsIsPartner = rangeContainedCondWide(o.addrExpr, nb, partnerRng.start, partnerRng.end, isMemory64);
            const stableBound =
              partnerInv.monotonic === "nondecreasing"
                ? `(bvuge ${partnerSym} ${o.valExpr})`
                : `(bvule ${partnerSym} ${o.valExpr})`;
            hyps.push(`(=> ${obsIsPartner} ${stableBound})`);
          }
        }

        const postRel =
          side === "left"
            ? buildTwoCellPred(rel, bits, newValExpr, partnerSym, resolvedEnv)
            : buildTwoCellPred(rel, bits, partnerSym, newValExpr, resolvedEnv);
        if (postRel === null) {
          return { ok: false, message: `could not build post-step predicate for relation '${rel.name}'` };
        }
        const hypFormula = hyps.length === 1 ? hyps[0]! : `(and ${hyps.join(" ")})`;
        return { ok: true, clause: `(=> ${hypFormula} ${postRel})` };
      };

      const leftRes = buildSideGuarantee("left");
      if (!leftRes.ok) return leftRes;
      clauses.push(leftRes.clause);

      const rightRes = buildSideGuarantee("right");
      if (!rightRes.ok) return rightRes;
      clauses.push(rightRes.clause);
    }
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
  paramExprs?: readonly (string | null)[] | null,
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
    let regStartWide: string;
    let regEndWide: string;
    if (reg.baseParam === undefined) {
      regStartWide = bvConstWide(reg.base, isMemory64);
      regEndWide = bvConstWide(reg.base + reg.size, isMemory64);
    } else {
      const pExpr =
        paramExprs !== undefined && paramExprs !== null && reg.baseParam < paramExprs.length
          ? (paramExprs[reg.baseParam] ?? null)
          : null;
      if (pExpr === null) continue;
      const pWide = zextAddrWide(pExpr, isMemory64);
      regStartWide = reg.base === 0 ? pWide : `(bvadd ${pWide} ${bvConstWide(reg.base, isMemory64)})`;
      regEndWide = `(bvadd ${pWide} ${bvConstWide(reg.base + reg.size, isMemory64)})`;
    }
    if (reg.kind === "shared_ro") {
      disjuncts.push(`(and (bvuge ${aWide} ${regStartWide}) (bvult ${aWide} ${regEndWide}))`);
    } else if (reg.kind === "thread_private" && tidWide !== null && reg.stride !== undefined && reg.stride > 0) {
      const strideWide = bvConstWide(reg.stride, isMemory64);
      const maxT = bvConstWide(ownership.maxThreads, isMemory64);
      const sliceLo = `(bvadd ${regStartWide} (bvmul ${tidWide} ${strideWide}))`;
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
