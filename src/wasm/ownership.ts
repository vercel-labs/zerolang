/**
 * Module-wide static WebAssembly threads memory-ownership verifier (`P4.4`).
 *
 * Proves static data-race freedom conditional on explicit host premises (`race_freedom:
 * "verified-static-conditional"`):
 *  - Every linear-memory access falls inside a declared disjoint partition:
 *      * `shared_ro`: read-only shared memory (ZERO writes, including atomic stores/RMWs/cmpxchg).
 *      * `atomic_only`: shared atomic memory (ONLY `0xfe` atomic ops; ZERO plain loads/stores).
 *      * `thread_private`: per-thread slice `[base + tid * stride, base + (tid + 1) * stride)`,
 *        enforcing BOTH lower (`addr >= base + tid * stride`) and upper
 *        (`addr + width <= base + (tid + 1) * stride`) bounds with no integer wrap across
 *        all `tid in [0, maxThreads)`.
 *  - Worker `tid` parameter is immutable (no `local.set`/`local.tee` writes to `tidParam`) and
 *    forwarded verbatim across direct and immutable-table indirect calls to any callee that
 *    (directly or transitively) accesses `thread_private` regions; helpers accessing zero
 *    `thread_private` regions may omit `tidParam`.
 *  - Zero unmodeled imported function callbacks (`imp.kind === "func"` refused fail-closed).
 *  - Zero `memory.grow` or `memory.init`; `memory.copy` and `memory.fill` are admitted only when
 *    every destination range is proved within `thread_private` and every source range is proved
 *    within `shared_ro` or `thread_private`.
 */
import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import type { WasmDecodedCodeBody, WasmDecodedModule, WasmInsn } from "./decode.ts";
import { wasmPrefixedOpStackArity } from "./recursion.ts";
import {
  type AbsVal,
  type AlignGuardMeta,
  type AlignMod,
  type CmpMeta,
  MAX_COMPOUND_CMPS,
  type RelState,
  WASM_SAFE_U64_MAX,
  WASM_U32_MAX,
  absTnum32,
  absTnum64,
  cloneAbs,
  cloneRelState,
  cmpStillFresh,
  evalI32Add,
  evalI32And,
  evalI32DivS,
  evalI32DivU,
  evalI32ExtendS,
  evalI32Mul,
  evalI32Or,
  evalI32RemS,
  evalI32RemU,
  evalI32Shl,
  evalI32ShrS,
  evalI32ShrU,
  evalI32Sub,
  evalI32WrapI64,
  evalI32Xor,
  evalI64Add,
  evalI64And,
  evalI64DivS,
  evalI64DivU,
  evalI64ExtendI32S,
  evalI64ExtendI32U,
  evalI64ExtendS,
  evalI64Mul,
  evalI64Or,
  evalI64RemS,
  evalI64RemU,
  evalI64Shl,
  evalI64ShrS,
  evalI64ShrU,
  evalI64Sub,
  evalI64Xor,
  evalSelectWithCond,
  evalSimdI32Range,
  gcd16,
  joinAbs,
  joinRelState,
  makeConst,
  makeConst64,
  makeInt,
  makeInt64,
  makeIntW,
  makeRelState,
  makeTop,
  minAlign,
  negateCmpOp,
  refineLocalsFromCmp,
} from "./transfer.ts";
import { safeU64Pages, type WasmProfile, type WasmValType } from "./types.ts";

export type WasmOwnershipRegionKind = "shared_ro" | "atomic_only" | "thread_private";

export type WasmOwnershipRegion = {
  readonly name: string;
  readonly kind: WasmOwnershipRegionKind;
  /**
   * Static byte base (when `baseParam === undefined`), or non-negative byte offset from
   * immutable parameter `baseParam` (default 0).
   */
  readonly base: number;
  readonly size: number;
  /**
   * Optional immutable WebAssembly parameter index (`0..63`, distinct from `tidParam`) rooting a
   * dynamic-base region (precedent: Linux eBPF pointer-plus-bounded-offset abstract domain in
   * `kernel/bpf/verifier.c` and RGSep parameterized heap regions, Vafeiadis & Parkinson CONCUR 2007).
   */
  readonly baseParam?: number;
  /** Required positive per-thread byte stride when `kind === "thread_private"`. */
  readonly stride?: number;
};

export type WasmOwnershipSpec = {
  readonly tidParam: number;
  readonly maxThreads: number;
  readonly regions: readonly WasmOwnershipRegion[];
};

export type WasmOwnershipResult =
  | {
      readonly ok: true;
      readonly race_freedom: "verified-static-conditional";
      readonly ownership_partition: WasmOwnershipSpec;
      readonly assumptions: readonly string[];
      readonly checked_functions: number;
      readonly checked_memory_ops: number;
    }
  | {
      readonly ok: false;
      readonly code: "invalid-ownership-spec" | "ownership-violation" | "ownership-budget-exceeded";
      readonly message: string;
      readonly funcIndex: number | null;
      readonly offset: number | null;
    };

const MAX_THREADS_BOUND = 4096;
const MAX_OWNERSHIP_REGIONS = 64;
const MAX_OWNERSHIP_FUNC_INSNS = 65_536;
/**
 * Aggregate instruction budget for static threads ownership checking.
 * Precedent: Linux kernel eBPF verifier `BPF_COMPLEXITY_LIMIT_INSNS = 1,000,000` (Linux 5.2+).
 */
const MAX_OWNERSHIP_TOTAL_INSNS = 1_000_000;
const SAFE_U64_MAX_HI32 = 0x001fffff;
/**
 * Deterministic work-unit budget for module-wide ownership verification (local engineering choice,
 * aligned with `WASM_MAX_VALIDATION_WORK` in `validate.ts` and `MAX_MODULE_VERIFY_WORK` in
 * `verify-leaf.ts`). Replaces wall-clock deadlines so verification verdicts and receipts are
 * host-speed-independent and reproducible while still failing closed against adversarial blowup
 * (precedent: Linux eBPF verifier complexity counter `BPF_COMPLEXITY_LIMIT_INSNS` and
 * `validate.ts`/`verify-leaf.ts` deterministic work budgets).
 */
export const DEFAULT_OWNERSHIP_WORK_BUDGET = 4_000_000;
const U32_LIMIT = 4_294_967_296;

export type OwnershipWorkBudget = { remaining: number };

export type VerifyWasmOwnershipOptions = {
  /** Selected/reachable defined code indices (0-based into `mod.codes`). Defaults to reachable exports + start. */
  readonly codeIndices?: readonly number[];
  /** Additional function indices (module-wide, including imported count) that must be included as roots alongside exports/start/tables. */
  readonly extraRootFuncIndices?: readonly number[];
  /** Optional deterministic work-unit budget (default `DEFAULT_OWNERSHIP_WORK_BUDGET`). */
  readonly maxWorkUnits?: number;
  /** Optional shared mutable work-unit counter (overrides `maxWorkUnits` when provided). */
  readonly workBudget?: OwnershipWorkBudget;
  /** Optional maximum total instructions across analyzed functions (default 1_000_000). */
  readonly maxTotalInstructions?: number;
};

function chargeWork(workBudget: OwnershipWorkBudget, units: number): boolean {
  workBudget.remaining -= units;
  return workBudget.remaining >= 0;
}

function makeWorkBudgetExceeded(
  budgetLimit: number,
  funcIndex: number | null,
  offset: number | null,
): WasmOwnershipResult {
  return {
    ok: false,
    code: "ownership-budget-exceeded",
    message: `static race-freedom verification exceeded work budget (${String(budgetLimit)} units)`,
    funcIndex,
    offset,
  };
}

/** Parses and structurally validates a JSON ownership partition document. */
export function parseWasmOwnershipJson(
  text: string,
): { ok: true; spec: WasmOwnershipSpec } | { ok: false; message: string } {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, message: "invalid ownership JSON: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, message: "ownership JSON root must be an object" };
  }
  const tidVal = objGet(root, "tid_param");
  const tidParam = tidVal !== null ? asSafeInt(tidVal) : null;
  if (tidParam === null || tidParam < 0 || tidParam > 63) {
    return { ok: false, message: "ownership.tid_param must be an integer in [0, 63]" };
  }
  const maxTVal = objGet(root, "max_threads");
  const maxThreads = maxTVal !== null ? asSafeInt(maxTVal) : null;
  if (maxThreads === null || maxThreads < 1 || maxThreads > MAX_THREADS_BOUND) {
    return { ok: false, message: `ownership.max_threads must be an integer in [1, ${String(MAX_THREADS_BOUND)}]` };
  }
  const regsVal = objGet(root, "regions");
  const regsArr = regsVal !== null ? asArr(regsVal) : null;
  if (regsArr === null || regsArr.length === 0 || regsArr.length > MAX_OWNERSHIP_REGIONS) {
    return { ok: false, message: `ownership.regions must be a non-empty array of at most ${String(MAX_OWNERSHIP_REGIONS)} regions` };
  }
  const regions: WasmOwnershipRegion[] = [];
  for (let i = 0; i < regsArr.length; i++) {
    const item = asObj(regsArr[i]!);
    if (item === null) return { ok: false, message: `ownership.regions[${String(i)}] must be an object` };
    const nameVal = objGet(item, "name");
    const name = nameVal !== null ? asString(nameVal) : null;
    if (name === null || name.length === 0 || name.length > 64) {
      return { ok: false, message: `ownership.regions[${String(i)}].name must be a non-empty string` };
    }
    const kindVal = objGet(item, "kind");
    const kind = kindVal !== null ? asString(kindVal) : null;
    if (kind !== "shared_ro" && kind !== "atomic_only" && kind !== "thread_private") {
      return { ok: false, message: `ownership.regions[${String(i)}].kind must be shared_ro, atomic_only, or thread_private` };
    }
    const baseParamVal = objGet(item, "base_param");
    let baseParam: number | undefined = undefined;
    if (baseParamVal !== undefined && baseParamVal !== null && baseParamVal.kind !== "null") {
      const bp = asSafeInt(baseParamVal);
      if (bp === null || bp < 0 || bp > 63) {
        return { ok: false, message: `ownership.regions[${String(i)}].base_param must be an integer in [0, 63]` };
      }
      if (bp === tidParam) {
        return { ok: false, message: `ownership.regions[${String(i)}].base_param (${String(bp)}) cannot equal tid_param` };
      }
      baseParam = bp;
    }
    const baseVal = objGet(item, "base");
    const sizeVal = objGet(item, "size");
    let base: number | null;
    if (baseParam !== undefined && (baseVal === undefined || baseVal === null || baseVal.kind === "null")) {
      base = 0;
    } else {
      base = baseVal !== null ? asSafeInt(baseVal) : null;
    }
    const size = sizeVal !== null ? asSafeInt(sizeVal) : null;
    if (base === null || base < 0 || size === null || size <= 0) {
      return { ok: false, message: `ownership.regions[${String(i)}] needs non-negative base and positive size` };
    }
    if (kind === "thread_private") {
      const strideVal = objGet(item, "stride");
      const stride = strideVal !== null ? asSafeInt(strideVal) : null;
      if (stride === null || stride <= 0) {
        return { ok: false, message: `thread_private region "${name}" requires positive integer stride` };
      }
      if (
        !Number.isSafeInteger(maxThreads * stride) ||
        maxThreads * stride > size ||
        !Number.isSafeInteger(base + size)
      ) {
        return {
          ok: false,
          message: `thread_private region "${name}" size (${String(size)}) < max_threads * stride (${String(maxThreads * stride)})`,
        };
      }
      regions.push(baseParam !== undefined ? { name, kind, base, size, baseParam, stride } : { name, kind, base, size, stride });
    } else {
      if (!Number.isSafeInteger(base + size)) {
        return { ok: false, message: `ownership.regions[${String(i)}] base + size exceeds safe integer range` };
      }
      regions.push(baseParam !== undefined ? { name, kind, base, size, baseParam } : { name, kind, base, size });
    }
  }
  return { ok: true, spec: { tidParam, maxThreads, regions } };
}

type PrivateCmpMeta = {
  /** Normalized unsigned/equality opcode in `{ 0x46 (eq), 0x47 (ne), 0x49 (lt_u), 0x4b (gt_u), 0x4d (le_u), 0x4f (ge_u) }`. */
  readonly op: number;
  readonly baseKind: "private_addr" | "param_addr";
  readonly baseParam: number | undefined;
  readonly stride: number;
  readonly lhsLocal: number;
  readonly lhsVersion: number;
  readonly lhsOffset: number;
  readonly rhsLocal: number;
  readonly rhsVersion: number;
  readonly rhsOffset: number;
  readonly lhsOffMin: number;
  readonly lhsOffMax: number;
  readonly rhsOffMin: number;
  readonly rhsOffMax: number;
};

type ScalarOwnershipVal = {
  readonly kind: "scalar";
  readonly abs: AbsVal;
  readonly ptrCmp: PrivateCmpMeta | null;
};

type ParamAddrOwnershipVal = {
  readonly kind: "param_addr";
  readonly param: number;
  readonly offMin: number;
  readonly offMax: number;
  readonly offAlign: AlignMod;
  readonly localIdx: number;
  readonly localVersion: number;
  readonly localOffset: number;
};

type PrivateAddrOwnershipVal = {
  readonly kind: "private_addr";
  readonly baseParam: number | undefined;
  readonly base: number;
  readonly stride: number;
  readonly offMin: number;
  readonly offMax: number;
  readonly offAlign: AlignMod;
  readonly localIdx: number;
  readonly localVersion: number;
  readonly localOffset: number;
};

type OwnershipVal =
  | ScalarOwnershipVal
  | { readonly kind: "tid" }
  | { readonly kind: "tid_scaled"; readonly scale: number }
  | ParamAddrOwnershipVal
  | PrivateAddrOwnershipVal;

const TOP_VAL: OwnershipVal = { kind: "scalar", abs: makeTop(32), ptrCmp: null };
const TOP_VAL64: OwnershipVal = { kind: "scalar", abs: makeTop(64), ptrCmp: null };

function makeScalarVal(abs: AbsVal, ptrCmp: PrivateCmpMeta | null = null): ScalarOwnershipVal {
  return { kind: "scalar", abs, ptrCmp };
}

function makeParamAddr(
  param: number,
  offMin: number,
  offMax: number,
  offAlign: AlignMod = 1,
  localIdx = -1,
  localVersion = -1,
  localOffset = 0,
): ParamAddrOwnershipVal {
  return { kind: "param_addr", param, offMin, offMax, offAlign, localIdx, localVersion, localOffset };
}

function makePrivateAddr(
  baseParam: number | undefined,
  base: number,
  stride: number,
  offMin: number,
  offMax: number,
  offAlign: AlignMod = 1,
  localIdx = -1,
  localVersion = -1,
  localOffset = 0,
): PrivateAddrOwnershipVal {
  return { kind: "private_addr", baseParam, base, stride, offMin, offMax, offAlign, localIdx, localVersion, localOffset };
}

function clearLocalTag(v: OwnershipVal): OwnershipVal {
  if (v.kind === "scalar") {
    if (v.abs.localIdx < 0 && v.abs.localOffset === 0 && v.ptrCmp === null) return v;
    const c = cloneAbs(v.abs);
    c.localIdx = -1;
    c.localVersion = -1;
    c.localOffset = 0;
    return makeScalarVal(c, v.ptrCmp);
  }
  if (v.kind === "param_addr") {
    if (v.localIdx < 0 && v.localOffset === 0) return v;
    return makeParamAddr(v.param, v.offMin, v.offMax, v.offAlign);
  }
  if (v.kind === "private_addr") {
    if (v.localIdx < 0 && v.localOffset === 0) return v;
    return makePrivateAddr(v.baseParam, v.base, v.stride, v.offMin, v.offMax, v.offAlign);
  }
  return v;
}

function isAbsZeroAligned(v: AbsVal, align: AlignMod): boolean {
  if (align <= 1) return true;
  const mask = align - 1;
  if (v.width === 64) {
    const t = absTnum64(v);
    return (t.mLo & mask) === 0 && (t.vLo & mask) === 0;
  }
  const t = absTnum32(v);
  return (t.m & mask) === 0 && (t.v & mask) === 0;
}

function tightenBoundsByAlign(lo: number, hi: number, align: AlignMod): { lo: number; hi: number } {
  if (align <= 1 || lo < 0 || hi < lo) return { lo, hi };
  const remLo = lo % align;
  const newLo = remLo === 0 ? lo : lo + (align - remLo);
  const newHi = hi - (hi % align);
  if (newLo <= newHi && Number.isSafeInteger(newLo) && Number.isSafeInteger(newHi)) {
    return { lo: newLo, hi: newHi };
  }
  return { lo, hi };
}

function tightenIntAbsByAlign(v: AbsVal): AbsVal {
  if (v.kind !== "int" || v.alignMod <= 1 || !isAbsZeroAligned(v, v.alignMod)) return v;
  const t = tightenBoundsByAlign(v.lo, v.hi, v.alignMod);
  if (t.lo === v.lo && t.hi === v.hi) return v;
  const out = cloneAbs(v);
  out.lo = t.lo;
  out.hi = t.hi;
  return out;
}

function joinVal(a: OwnershipVal, b: OwnershipVal): OwnershipVal {
  if (a.kind === "tid" && b.kind === "tid") return a;
  if (a.kind === "tid_scaled" && b.kind === "tid_scaled" && a.scale === b.scale) return a;
  if (a.kind === "scalar" && b.kind === "scalar") {
    return makeScalarVal(joinAbs(a.abs, b.abs));
  }
  if (a.kind === "param_addr" && b.kind === "param_addr" && a.param === b.param) {
    return makeParamAddr(
      a.param,
      Math.min(a.offMin, b.offMin),
      Math.max(a.offMax, b.offMax),
      minAlign(a.offAlign, b.offAlign),
    );
  }
  if (
    a.kind === "private_addr" &&
    b.kind === "private_addr" &&
    a.baseParam === b.baseParam &&
    a.stride === b.stride
  ) {
    const totMin = Math.min(a.base + a.offMin, b.base + b.offMin);
    const totMax = Math.max(a.base + a.offMax, b.base + b.offMax);
    const newBase = Math.min(a.base, b.base);
    return makePrivateAddr(
      a.baseParam,
      newBase,
      a.stride,
      totMin - newBase,
      totMax - newBase,
      minAlign(a.offAlign, b.offAlign),
    );
  }
  if (a.kind === "tid_scaled" && b.kind === "private_addr" && b.baseParam === undefined && a.scale === b.stride) {
    return makePrivateAddr(undefined, 0, a.scale, 0, b.base + b.offMax, minAlign(16, b.offAlign));
  }
  if (b.kind === "tid_scaled" && a.kind === "private_addr" && a.baseParam === undefined && b.scale === a.stride) {
    return makePrivateAddr(undefined, 0, b.scale, 0, a.base + a.offMax, minAlign(16, a.offAlign));
  }
  return TOP_VAL;
}

function tnumSubsumes32(subV: number, subM: number, supV: number, supM: number): boolean {
  const knownSup = ~supM >>> 0;
  if (((subM >>> 0) & knownSup) !== 0) return false;
  return ((((subV >>> 0) ^ (supV >>> 0)) >>> 0) & knownSup) === 0;
}

function isAbsSubsumed(sub: AbsVal, sup: AbsVal): boolean {
  if (sup.kind === "top") {
    if (sub.width !== sup.width) {
      return sup.alignMod === 1 && (sup.width === 64
        ? absTnum64(sup).mLo === 0xffffffff && absTnum64(sup).mHi === 0xffffffff
        : absTnum32(sup).m === 0xffffffff);
    }
    if (sup.alignMod > 1 && sub.alignMod < sup.alignMod) return false;
    if (sup.width === 64) {
      const st = absTnum64(sub);
      const pt = absTnum64(sup);
      return tnumSubsumes32(st.vLo, st.mLo, pt.vLo, pt.mLo) && tnumSubsumes32(st.vHi, st.mHi, pt.vHi, pt.mHi);
    }
    const st = absTnum32(sub);
    const pt = absTnum32(sup);
    return tnumSubsumes32(st.v, st.m, pt.v, pt.m);
  }
  if (sub.kind !== "int" || sup.kind !== "int") return false;
  if (sub.width !== sup.width) return false;
  if (sub.lo < sup.lo || sub.hi > sup.hi) return false;
  if (sub.alignMod < sup.alignMod) return false;
  if (sup.width === 64) {
    const st = absTnum64(sub);
    const pt = absTnum64(sup);
    return tnumSubsumes32(st.vLo, st.mLo, pt.vLo, pt.mLo) && tnumSubsumes32(st.vHi, st.mHi, pt.vHi, pt.mHi);
  }
  const st = absTnum32(sub);
  const pt = absTnum32(sup);
  return tnumSubsumes32(st.v, st.m, pt.v, pt.m);
}

function isValSubsumed(sub: OwnershipVal, sup: OwnershipVal): boolean {
  if (sup.kind === "scalar" && sup.abs.kind === "top" && sup.abs.alignMod === 1) {
    const isPureTop =
      sup.abs.width === 64
        ? absTnum64(sup.abs).mLo === 0xffffffff && absTnum64(sup.abs).mHi === 0xffffffff
        : absTnum32(sup.abs).m === 0xffffffff;
    if (isPureTop) return true;
  }
  if (sub.kind === "scalar" && sup.kind === "scalar") {
    return isAbsSubsumed(sub.abs, sup.abs);
  }
  if (sub.kind === "tid" && sup.kind === "tid") return true;
  if (sub.kind === "tid_scaled" && sup.kind === "tid_scaled") return sub.scale === sup.scale;
  if (sub.kind === "param_addr" && sup.kind === "param_addr") {
    return (
      sub.param === sup.param &&
      sub.offMin >= sup.offMin &&
      sub.offMax <= sup.offMax &&
      sub.offAlign >= sup.offAlign
    );
  }
  if (sub.kind === "private_addr" && sup.kind === "private_addr") {
    return (
      sub.baseParam === sup.baseParam &&
      sub.stride === sup.stride &&
      sub.base + sub.offMin >= sup.base + sup.offMin &&
      sub.base + sub.offMax <= sup.base + sup.offMax &&
      sub.offAlign >= sup.offAlign
    );
  }
  if (sub.kind === "tid_scaled" && sup.kind === "private_addr") {
    return (
      sup.baseParam === undefined &&
      sup.stride === sub.scale &&
      0 >= sup.base + sup.offMin &&
      0 <= sup.base + sup.offMax
    );
  }
  return false;
}

function pickUpwardThreshold(curHi: number, thresholds: readonly number[], align: AlignMod, limit: number): number {
  for (let i = 0; i < thresholds.length; i++) {
    const raw = thresholds[i] as number;
    if (raw < curHi || raw > limit) continue;
    const candidate = align > 1 ? raw - (raw % align) : raw;
    if (candidate >= curHi && candidate <= limit) return candidate;
  }
  return limit;
}

function pickDownwardThreshold(curLo: number, thresholds: readonly number[], align: AlignMod): number {
  for (let i = thresholds.length - 1; i >= 0; i--) {
    const raw = thresholds[i] as number;
    if (raw > curLo || raw < 0) continue;
    const rem = align > 1 ? raw % align : 0;
    const candidate = rem === 0 ? raw : raw + (align - rem);
    if (candidate <= curLo && candidate >= 0) return candidate;
  }
  return 0;
}

function widenValWithThresholds(
  prev: OwnershipVal,
  joined: OwnershipVal,
  thresholds: readonly number[],
  addrLimit: number,
  isMemory64: boolean,
  maxThreads: number,
  maxRegionEndByParam: ReadonlyMap<number, number>,
): OwnershipVal {
  if (prev.kind === "scalar" && joined.kind === "scalar" && prev.abs.kind === "int" && joined.abs.kind === "int" && prev.abs.width === joined.abs.width) {
    const w = joined.abs.width;
    const maxBound = w === 64 ? WASM_SAFE_U64_MAX : WASM_U32_MAX;
    const align: AlignMod = isAbsZeroAligned(joined.abs, joined.abs.alignMod) ? joined.abs.alignMod : 1;
    let newLo = joined.abs.lo;
    let newHi = joined.abs.hi;
    if (joined.abs.hi > prev.abs.hi) {
      newHi = pickUpwardThreshold(joined.abs.hi, thresholds, align, maxBound);
    }
    if (joined.abs.lo < prev.abs.lo) {
      newLo = pickDownwardThreshold(joined.abs.lo, thresholds, align);
    }
    if (newLo <= newHi && newLo >= 0 && newHi <= maxBound) {
      return makeScalarVal(makeIntW(w, newLo, newHi, null, -1, 0, -1, align));
    }
    return w === 64 ? TOP_VAL64 : TOP_VAL;
  }
  const uAddrMax = isMemory64 ? WASM_SAFE_U64_MAX : U32_LIMIT - 1;
  if (
    prev.kind === "private_addr" &&
    joined.kind === "private_addr" &&
    prev.baseParam === joined.baseParam &&
    prev.stride === joined.stride
  ) {
    const prevTotMin = prev.base + prev.offMin;
    const prevTotMax = prev.base + prev.offMax;
    const jTotMin = joined.base + joined.offMin;
    const jTotMax = joined.base + joined.offMax;
    const align = joined.offAlign;
    const tidSpan = (maxThreads - 1) * joined.stride;
    let maxTotal: number;
    if (joined.baseParam === undefined) {
      maxTotal = Math.min(addrLimit, uAddrMax) - tidSpan;
    } else {
      const regionEnd = maxRegionEndByParam.get(joined.baseParam);
      if (regionEnd === undefined) return isMemory64 ? TOP_VAL64 : TOP_VAL;
      const maxParam = addrLimit - regionEnd;
      maxTotal = Math.min(addrLimit, uAddrMax - maxParam - tidSpan);
    }
    let newTotMin = jTotMin;
    let newTotMax = jTotMax;
    if (jTotMax > prevTotMax) {
      newTotMax = pickUpwardThreshold(jTotMax, thresholds, align, maxTotal);
    }
    if (jTotMin < prevTotMin) {
      newTotMin = pickDownwardThreshold(jTotMin, thresholds, align);
    }
    if (newTotMin >= 0 && newTotMin <= newTotMax && newTotMax <= maxTotal) {
      const newBase = Math.min(joined.base, newTotMin);
      return makePrivateAddr(joined.baseParam, newBase, joined.stride, newTotMin - newBase, newTotMax - newBase, align);
    }
    return isMemory64 ? TOP_VAL64 : TOP_VAL;
  }
  if (prev.kind === "param_addr" && joined.kind === "param_addr" && prev.param === joined.param) {
    const align = joined.offAlign;
    const regionEnd = maxRegionEndByParam.get(joined.param);
    if (regionEnd === undefined) return isMemory64 ? TOP_VAL64 : TOP_VAL;
    const maxParam = addrLimit - regionEnd;
    const maxTotal = Math.min(addrLimit, uAddrMax - maxParam);
    let newMin = joined.offMin;
    let newMax = joined.offMax;
    if (joined.offMax > prev.offMax) {
      newMax = pickUpwardThreshold(joined.offMax, thresholds, align, maxTotal);
    }
    if (joined.offMin < prev.offMin) {
      newMin = pickDownwardThreshold(joined.offMin, thresholds, align);
    }
    if (newMin >= 0 && newMin <= newMax && newMax <= maxTotal) {
      return makeParamAddr(joined.param, newMin, newMax, align);
    }
    return isMemory64 ? TOP_VAL64 : TOP_VAL;
  }
  return joined.kind === "scalar" && joined.abs.width === 64 ? TOP_VAL64 : TOP_VAL;
}

function popVal(stack: OwnershipVal[], minDepth: number): OwnershipVal {
  return stack.length > minDepth ? (stack.pop() as OwnershipVal) : TOP_VAL;
}

function wasmCoreOpStackArity(op: number, sub: number | null): { readonly pops: number; readonly pushes: number } | null {
  if (op === 0x23 || op === 0x3f || op === 0x43 || op === 0x44) return { pops: 0, pushes: 1 };
  if (op === 0x24) return { pops: 1, pushes: 0 };
  if (op >= 0x5b && op <= 0x66) return { pops: 2, pushes: 1 };
  if ((op >= 0x67 && op <= 0x69) || (op >= 0x79 && op <= 0x7b)) return { pops: 1, pushes: 1 };
  if ((op >= 0x6a && op <= 0x78) || (op >= 0x7c && op <= 0x8a)) return { pops: 2, pushes: 1 };
  if ((op >= 0x8b && op <= 0x91) || (op >= 0x99 && op <= 0x9f)) return { pops: 1, pushes: 1 };
  if ((op >= 0x92 && op <= 0x98) || (op >= 0xa0 && op <= 0xa6)) return { pops: 2, pushes: 1 };
  if (op >= 0xa7 && op <= 0xc4) return { pops: 1, pushes: 1 };
  return wasmPrefixedOpStackArity(op, sub);
}

type OwnershipImmutableTable = {
  readonly tableIndex: number;
  readonly size: number;
  readonly slots: readonly (number | null)[];
  readonly slotSigIds: readonly (number | null)[];
  readonly targetsBySigId: ReadonlyMap<number, readonly number[]>;
};

type OwnershipTableAnalysis = {
  readonly immutableTables: ReadonlyMap<number, OwnershipImmutableTable>;
  readonly typeSigIds: readonly number[];
  readonly exportedTables: ReadonlySet<number>;
  readonly hostCallableElementFuncs: ReadonlySet<number>;
};

const MAX_IMMUTABLE_TABLES = 64;
const MAX_IMMUTABLE_TABLE_SIZE = 1024;
const MAX_TOTAL_IMMUTABLE_SLOTS = 8192;

function analyzeOwnershipTables(
  mod: WasmDecodedModule,
  importedFuncs: number,
  workBudget: OwnershipWorkBudget,
): OwnershipTableAnalysis | null {
  if (!chargeWork(workBudget, 1 + mod.imports.length + mod.exports.length + mod.tables.length + mod.types.length)) {
    return null;
  }
  const typeSigIds: number[] = [];
  const sigKeyToId = new Map<string, number>();
  let nextSigId = 0;
  for (let i = 0; i < mod.types.length; i++) {
    const ft = mod.types[i]!;
    if (!chargeWork(workBudget, 1 + ft.params.length + ft.results.length)) return null;
    const key = ft.params.join(",") + "|" + ft.results.join(",");
    let id = sigKeyToId.get(key);
    if (id === undefined) {
      id = nextSigId;
      nextSigId += 1;
      sigKeyToId.set(key, id);
    }
    typeSigIds.push(id);
  }

  let importedTables = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if (mod.imports[i]!.desc.kind === "table") importedTables += 1;
  }
  const exportedTables = new Set<number>();
  for (let i = 0; i < mod.exports.length; i++) {
    const ex = mod.exports[i]!;
    if (ex.kind === "table") exportedTables.add(ex.index);
  }

  // Scan ALL defined code bodies for table-mutating instructions (`table.set`, `table.init`, `table.copy`, `table.grow`, `table.fill`).
  const mutatedTables = new Set<number>();
  for (let ci = 0; ci < mod.codes.length; ci++) {
    const body = mod.codes[ci];
    if (body === undefined) continue;
    if (!chargeWork(workBudget, 1 + body.insns.length)) return null;
    for (let ii = 0; ii < body.insns.length; ii++) {
      const insn = body.insns[ii] as WasmInsn;
      if (insn.opcode === 0x26) {
        if (insn.imm.kind === "u32") mutatedTables.add(insn.imm.value);
        else mutatedTables.add(-1);
      } else if (insn.opcode === 0xfc && insn.subOpcode !== null) {
        const sub = insn.subOpcode;
        if (sub === 12 || sub === 14 || sub === 15 || sub === 17) {
          if (insn.imm.kind === "u32") mutatedTables.add(insn.imm.value);
          else if (insn.imm.kind === "u32_pair") mutatedTables.add(sub === 12 ? insn.imm.second : insn.imm.first);
          else mutatedTables.add(-1);
        }
      }
    }
  }

  const totalFuncs = importedFuncs + mod.functions.length;
  const allFuncTypeIndices: number[] = [];
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind === "func") allFuncTypeIndices.push(imp.desc.typeIndex);
  }
  for (let i = 0; i < mod.functions.length; i++) {
    allFuncTypeIndices.push(mod.functions[i] as number);
  }

  const candidateSlots = new Map<number, { size: number; slots: (number | null)[] }>();
  let totalSlots = 0;
  if (!mutatedTables.has(-1)) {
    for (let i = 0; i < mod.tables.length; i++) {
      const ti = importedTables + i;
      const tbl = mod.tables[i]!;
      if (
        tbl.elemType !== "funcref" ||
        exportedTables.has(ti) ||
        mutatedTables.has(ti) ||
        tbl.limits.max === null ||
        tbl.limits.min !== tbl.limits.max ||
        tbl.limits.min <= 0 ||
        tbl.limits.min > MAX_IMMUTABLE_TABLE_SIZE
      ) {
        continue;
      }
      const size = tbl.limits.min;
      if (candidateSlots.size + 1 > MAX_IMMUTABLE_TABLES || totalSlots + size > MAX_TOTAL_IMMUTABLE_SLOTS) {
        continue;
      }
      if (!chargeWork(workBudget, size)) return null;
      totalSlots += size;
      const slots: (number | null)[] = new Array<number | null>(size).fill(null);
      candidateSlots.set(ti, { size, slots });
    }
  }

  for (let ei = 0; ei < mod.elements.length; ei++) {
    if (!chargeWork(workBudget, 1)) return null;
    const elem = mod.elements[ei]!;
    if (elem.mode !== "active") continue;
    const targetTbl = elem.tableIndex ?? 0;
    const cand = candidateSlots.get(targetTbl);
    if (cand === undefined) continue;
    if (elem.refType !== "funcref" || elem.offsetExpr === null) {
      candidateSlots.delete(targetTbl);
      continue;
    }
    let offsetConst: number | null = null;
    if (
      elem.offsetExpr.length >= 1 &&
      elem.offsetExpr[0]!.opcode === 0x41 &&
      elem.offsetExpr[0]!.imm.kind === "i32" &&
      (elem.offsetExpr.length === 1 || (elem.offsetExpr.length === 2 && elem.offsetExpr[1]!.opcode === 0x0b))
    ) {
      offsetConst = elem.offsetExpr[0]!.imm.value >>> 0;
    }
    if (offsetConst === null) {
      candidateSlots.delete(targetTbl);
      continue;
    }
    if (elem.funcIndices !== null) {
      if (!chargeWork(workBudget, elem.funcIndices.length)) return null;
      if (offsetConst + elem.funcIndices.length > cand.size) {
        candidateSlots.delete(targetTbl);
        continue;
      }
      let okSeg = true;
      for (let j = 0; j < elem.funcIndices.length; j++) {
        const fn = elem.funcIndices[j] as number;
        if (fn < 0 || fn >= totalFuncs) {
          okSeg = false;
          break;
        }
        cand.slots[offsetConst + j] = fn;
      }
      if (!okSeg) candidateSlots.delete(targetTbl);
    } else if (elem.initExprs !== null) {
      if (!chargeWork(workBudget, elem.initExprs.length)) return null;
      if (offsetConst + elem.initExprs.length > cand.size) {
        candidateSlots.delete(targetTbl);
        continue;
      }
      let okSeg = true;
      for (let j = 0; j < elem.initExprs.length; j++) {
        const expr = elem.initExprs[j]!;
        if (
          expr.length >= 1 &&
          expr[0]!.opcode === 0xd2 &&
          expr[0]!.imm.kind === "u32" &&
          (expr.length === 1 || (expr.length === 2 && expr[1]!.opcode === 0x0b))
        ) {
          const fn = expr[0]!.imm.value;
          if (fn < 0 || fn >= totalFuncs) {
            okSeg = false;
            break;
          }
          cand.slots[offsetConst + j] = fn;
        } else {
          okSeg = false;
          break;
        }
      }
      if (!okSeg) candidateSlots.delete(targetTbl);
    } else {
      candidateSlots.delete(targetTbl);
    }
  }

  const immutableTables = new Map<number, OwnershipImmutableTable>();
  for (const [ti, cand] of candidateSlots.entries()) {
    if (!chargeWork(workBudget, cand.size + 1)) return null;
    const slotSigIds: (number | null)[] = [];
    const targetsBySigId = new Map<number, number[]>();
    const seenBySig = new Map<number, Set<number>>();
    for (let s = 0; s < cand.slots.length; s++) {
      const fn = cand.slots[s];
      if (fn === null || fn === undefined) {
        slotSigIds.push(null);
        continue;
      }
      const fnTypeIdx = allFuncTypeIndices[fn];
      const sigId = fnTypeIdx !== undefined ? typeSigIds[fnTypeIdx] : undefined;
      if (sigId === undefined) {
        slotSigIds.push(null);
        continue;
      }
      slotSigIds.push(sigId);
      let seen = seenBySig.get(sigId);
      let list = targetsBySigId.get(sigId);
      if (seen === undefined || list === undefined) {
        seen = new Set<number>();
        list = [];
        seenBySig.set(sigId, seen);
        targetsBySigId.set(sigId, list);
      }
      if (!seen.has(fn)) {
        seen.add(fn);
        list.push(fn);
      }
    }
    immutableTables.set(ti, {
      tableIndex: ti,
      size: cand.size,
      slots: cand.slots,
      slotSigIds,
      targetsBySigId,
    });
  }

  // Functions placed in exported/imported/mutated/non-immutable tables can be invoked directly by the host -> roots.
  const hostCallableElementFuncs = new Set<number>();
  for (let ei = 0; ei < mod.elements.length; ei++) {
    const el = mod.elements[ei]!;
    const tblIdx = el.tableIndex ?? 0;
    const isPrivateImmutable = el.mode === "active" && immutableTables.has(tblIdx);
    if (isPrivateImmutable) continue;
    if (el.funcIndices !== null) {
      for (let j = 0; j < el.funcIndices.length; j++) {
        const ci = (el.funcIndices[j] as number) - importedFuncs;
        if (ci >= 0 && ci < mod.codes.length) hostCallableElementFuncs.add(ci);
      }
    }
    if (el.initExprs !== null) {
      for (let j = 0; j < el.initExprs.length; j++) {
        const expr = el.initExprs[j]!;
        for (let k = 0; k < expr.length; k++) {
          const ins = expr[k] as WasmInsn;
          if (ins.opcode === 0xd2 && ins.imm.kind === "u32") {
            const ci = ins.imm.value - importedFuncs;
            if (ci >= 0 && ci < mod.codes.length) hostCallableElementFuncs.add(ci);
          }
        }
      }
    }
  }

  return { immutableTables, typeSigIds, exportedTables, hostCallableElementFuncs };
}

function resolveBlockTypeArity(
  insn: WasmInsn,
  mod: WasmDecodedModule,
): { readonly params: number; readonly results: number } | null {
  if (insn.imm.kind !== "blocktype") return null;
  const bt = insn.imm.blockType;
  if (bt.kind === "empty") return { params: 0, results: 0 };
  if (bt.kind === "valtype") return { params: 0, results: 1 };
  const ft = mod.types[bt.typeIndex];
  if (ft === undefined) return null;
  return { params: ft.params.length, results: ft.results.length };
}

function countImportedFuncs(mod: WasmDecodedModule): number {
  let n = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if (mod.imports[i]!.desc.kind === "func") n += 1;
  }
  return n;
}

function computeReachableCodeIndices(
  mod: WasmDecodedModule,
  importedFuncs: number,
  workBudget: OwnershipWorkBudget,
  extraRootFuncIndices?: readonly number[],
): number[] | null {
  const definedCount = mod.codes.length;
  const roots: number[] = [];
  const seen = new Set<number>();
  const addDef = (funcIdx: number): void => {
    const ci = funcIdx - importedFuncs;
    if (ci >= 0 && ci < definedCount && !seen.has(ci)) {
      seen.add(ci);
      roots.push(ci);
    }
  };
  const scanRefFuncs = (insns: readonly WasmInsn[]): boolean => {
    if (!chargeWork(workBudget, 1 + insns.length)) return false;
    for (let i = 0; i < insns.length; i++) {
      const ins = insns[i] as WasmInsn;
      if (ins.opcode === 0xd2 && ins.imm.kind === "u32") {
        addDef(ins.imm.value);
      }
    }
    return true;
  };
  if (extraRootFuncIndices !== undefined) {
    if (!chargeWork(workBudget, extraRootFuncIndices.length)) return null;
    for (let i = 0; i < extraRootFuncIndices.length; i++) {
      addDef(extraRootFuncIndices[i] as number);
    }
  }
  if (mod.start !== null) addDef(mod.start);
  if (!chargeWork(workBudget, 1 + mod.exports.length)) return null;
  for (let i = 0; i < mod.exports.length; i++) {
    const ex = mod.exports[i]!;
    if (ex.kind === "func") addDef(ex.index);
  }
  // Include all functions referenced in element segments (exported/active/passive funcref tables)
  if (!chargeWork(workBudget, mod.elements.length)) return null;
  for (let i = 0; i < mod.elements.length; i++) {
    const el = mod.elements[i]!;
    if (el.funcIndices !== null) {
      if (!chargeWork(workBudget, el.funcIndices.length)) return null;
      for (let j = 0; j < el.funcIndices.length; j++) {
        addDef(el.funcIndices[j] as number);
      }
    }
    if (el.initExprs !== null) {
      for (let j = 0; j < el.initExprs.length; j++) {
        if (!scanRefFuncs(el.initExprs[j] as WasmInsn[])) return null;
      }
    }
  }
  // Include any functions referenced in global initializers (`ref.func`)
  for (let i = 0; i < mod.globals.length; i++) {
    if (!scanRefFuncs(mod.globals[i]!.init)) return null;
  }
  if (roots.length === 0) {
    if (!chargeWork(workBudget, definedCount)) return null;
    for (let ci = 0; ci < definedCount; ci++) {
      seen.add(ci);
      roots.push(ci);
    }
    return roots;
  }
  const order: number[] = [];
  const queue: number[] = roots.slice();
  let head = 0;
  while (head < queue.length) {
    const ci = queue[head++] as number;
    order.push(ci);
    const body = mod.codes[ci];
    if (body === undefined) {
      if (!chargeWork(workBudget, 1)) return null;
      continue;
    }
    if (!chargeWork(workBudget, 1 + body.insns.length)) return null;
    for (let ii = 0; ii < body.insns.length; ii++) {
      const ins = body.insns[ii] as WasmInsn;
      if ((ins.opcode === 0x10 || ins.opcode === 0x12 || ins.opcode === 0xd2) && ins.imm.kind === "u32") {
        const calleeCi = ins.imm.value - importedFuncs;
        if (calleeCi >= 0 && calleeCi < definedCount && !seen.has(calleeCi)) {
          seen.add(calleeCi);
          queue.push(calleeCi);
        }
      }
    }
  }
  return order;
}

type MemOpClass = {
  readonly width: number;
  readonly isWrite: boolean;
  readonly isAtomic: boolean;
};

function classifyWasmMemOp(insn: WasmInsn): MemOpClass | null {
  const op = insn.opcode;
  // Standard scalar loads (0x28..0x35)
  if (op === 0x28 || op === 0x2a) return { width: 4, isWrite: false, isAtomic: false };
  if (op === 0x29 || op === 0x2b) return { width: 8, isWrite: false, isAtomic: false };
  if (op === 0x2c || op === 0x2d || op === 0x30 || op === 0x31) return { width: 1, isWrite: false, isAtomic: false };
  if (op === 0x2e || op === 0x2f || op === 0x32 || op === 0x33) return { width: 2, isWrite: false, isAtomic: false };
  if (op === 0x34 || op === 0x35) return { width: 4, isWrite: false, isAtomic: false };
  // Standard scalar stores (0x36..0x3e)
  if (op === 0x36 || op === 0x38) return { width: 4, isWrite: true, isAtomic: false };
  if (op === 0x37 || op === 0x39) return { width: 8, isWrite: true, isAtomic: false };
  if (op === 0x3a || op === 0x3c) return { width: 1, isWrite: true, isAtomic: false };
  if (op === 0x3b || op === 0x3d) return { width: 2, isWrite: true, isAtomic: false };
  if (op === 0x3e) return { width: 4, isWrite: true, isAtomic: false };
  // SIMD 0xfd memory loads/stores
  if (op === 0xfd && insn.subOpcode !== null) {
    const s = insn.subOpcode;
    if (s === 0x00) return { width: 16, isWrite: false, isAtomic: false }; // v128.load
    if (s >= 0x01 && s <= 0x06) return { width: 8, isWrite: false, isAtomic: false }; // v128.loadNxM
    if (s === 0x07) return { width: 1, isWrite: false, isAtomic: false };
    if (s === 0x08) return { width: 2, isWrite: false, isAtomic: false };
    if (s === 0x09) return { width: 4, isWrite: false, isAtomic: false };
    if (s === 0x0a) return { width: 8, isWrite: false, isAtomic: false };
    if (s === 0x5c) return { width: 4, isWrite: false, isAtomic: false };
    if (s === 0x5d) return { width: 8, isWrite: false, isAtomic: false };
    if (s === 0x0b) return { width: 16, isWrite: true, isAtomic: false }; // v128.store
    if (s === 0x54) return { width: 1, isWrite: false, isAtomic: false };
    if (s === 0x55) return { width: 2, isWrite: false, isAtomic: false };
    if (s === 0x56) return { width: 4, isWrite: false, isAtomic: false };
    if (s === 0x57) return { width: 8, isWrite: false, isAtomic: false };
    if (s === 0x58) return { width: 1, isWrite: true, isAtomic: false };
    if (s === 0x59) return { width: 2, isWrite: true, isAtomic: false };
    if (s === 0x5a) return { width: 4, isWrite: true, isAtomic: false };
    if (s === 0x5b) return { width: 8, isWrite: true, isAtomic: false };
  }
  // Atomic 0xfe memory ops
  if (op === 0xfe && insn.subOpcode !== null) {
    const s = insn.subOpcode;
    if (s === 0x00) return { width: 4, isWrite: false, isAtomic: true }; // memory.atomic.notify
    if (s === 0x01) return { width: 4, isWrite: false, isAtomic: true }; // memory.atomic.wait32
    if (s === 0x02) return { width: 8, isWrite: false, isAtomic: true }; // memory.atomic.wait64
    if (s === 0x03) return null; // atomic.fence (no address operand)
    // atomic loads (0x10..0x16)
    if (s === 0x10 || s === 0x16) return { width: 4, isWrite: false, isAtomic: true };
    if (s === 0x11) return { width: 8, isWrite: false, isAtomic: true };
    if (s === 0x12 || s === 0x14) return { width: 1, isWrite: false, isAtomic: true };
    if (s === 0x13 || s === 0x15) return { width: 2, isWrite: false, isAtomic: true };
    // atomic stores (0x17..0x1d)
    if (s === 0x17 || s === 0x1d) return { width: 4, isWrite: true, isAtomic: true };
    if (s === 0x18) return { width: 8, isWrite: true, isAtomic: true };
    if (s === 0x19 || s === 0x1b) return { width: 1, isWrite: true, isAtomic: true };
    if (s === 0x1a || s === 0x1c) return { width: 2, isWrite: true, isAtomic: true };
    // atomic RMW + cmpxchg (0x1e..0x4e) — all write memory!
    if (s >= 0x1e && s <= 0x4e) {
      const rem = (s - 0x1e) % 7;
      const w = rem === 0 || rem === 6 ? 4 : rem === 1 ? 8 : rem === 2 || rem === 4 ? 1 : 2;
      return { width: w, isWrite: true, isAtomic: true };
    }
  }
  return null;
}

function checkMemAccessOwnership(
  addrVal: OwnershipVal,
  memOffset: number,
  memOffsetHi: number,
  cls: MemOpClass,
  spec: WasmOwnershipSpec,
  memLimit: number,
  funcIndex: number,
  insn: WasmInsn,
  isMemory64: boolean,
): WasmOwnershipResult | null {
  const offHi = memOffsetHi >>> 0;
  if (memOffset < 0 || (!isMemory64 && offHi !== 0) || offHi > SAFE_U64_MAX_HI32) {
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} uses out-of-range static offset`,
      funcIndex,
      offset: insn.offset,
    };
  }
  const effOffset = isMemory64 ? offHi * 4294967296 + (memOffset >>> 0) : memOffset;
  if (!Number.isSafeInteger(effOffset) || effOffset < 0 || cls.width > memLimit || effOffset > memLimit - cls.width) {
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} static offset ${String(effOffset)} exceeds memory bounds ${String(memLimit)}`,
      funcIndex,
      offset: insn.offset,
    };
  }

  // Case 1: Thread-private symbolic address `[param[baseParam] +] base + tid * stride + [offMin, offMax]`
  if (addrVal.kind === "private_addr") {
    const totalMin = addrVal.base + addrVal.offMin + effOffset;
    const totalMax = addrVal.base + addrVal.offMax + effOffset;
    const totalEnd = totalMax + cls.width;
    if (!Number.isSafeInteger(totalMin) || !Number.isSafeInteger(totalMax) || !Number.isSafeInteger(totalEnd)) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} private address offset overflows safe integer bounds`,
        funcIndex,
        offset: insn.offset,
      };
    }
    let matchedRegion: WasmOwnershipRegion | null = null;
    for (let i = 0; i < spec.regions.length; i++) {
      const r = spec.regions[i]!;
      if (r.kind !== "thread_private") continue;
      if (r.baseParam !== addrVal.baseParam) continue;
      const stride = r.stride ?? 0;
      if (addrVal.stride !== stride) continue;
      const inByTotal = totalMin >= r.base && totalMin < r.base + r.size;
      const inByBase = addrVal.base >= r.base && addrVal.base < r.base + r.size;
      if (!inByTotal && !inByBase) continue;
      matchedRegion = r;
      const sliceMin = totalMin - r.base;
      const sliceEnd = totalEnd - r.base;
      // Enforce BOTH lower (`sliceMin >= 0`) AND upper (`sliceEnd <= stride`) private-slice bounds
      // and no wrap across `[0, maxThreads)`!
      const worstHi = r.base + (spec.maxThreads - 1) * stride + sliceEnd;
      if (
        sliceMin >= 0 &&
        sliceEnd <= stride &&
        Number.isSafeInteger(worstHi) &&
        worstHi <= r.base + r.size &&
        worstHi <= memLimit
      ) {
        return null;
      }
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} violates thread_private slice bounds for "${r.name}" (relative [${String(sliceMin)}, ${String(sliceEnd)}) must lie within [0, ${String(stride)}))`,
        funcIndex,
        offset: insn.offset,
      };
    }
    if (matchedRegion === null) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} private address (base=${String(addrVal.base)}, stride=${String(addrVal.stride)}) matches no declared thread_private region`,
        funcIndex,
        offset: insn.offset,
      };
    }
  }

  // Case 1b: Dynamic-base parameter address `param[p] + [offMin, offMax]` (valid ONLY for matching `shared_ro` reads and `atomic_only` atomics!)
  if (addrVal.kind === "param_addr") {
    const lo = addrVal.offMin + effOffset;
    const hi = addrVal.offMax + effOffset + cls.width;
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi > memLimit || hi < lo) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} dynamic-base offset [${String(lo)}, ${String(hi)}) from param ${String(addrVal.param)} wraps or exceeds memory bounds`,
        funcIndex,
        offset: insn.offset,
      };
    }
    for (let i = 0; i < spec.regions.length; i++) {
      const r = spec.regions[i]!;
      if (r.baseParam !== addrVal.param) continue;
      if (lo >= r.base && hi <= r.base + r.size) {
        if (r.kind === "shared_ro") {
          if (cls.isWrite) {
            return {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} writes (plain or atomic) to dynamic shared_ro region "${r.name}" (param ${String(r.baseParam)} + [${String(r.base)}, ${String(r.base + r.size)}))`,
              funcIndex,
              offset: insn.offset,
            };
          }
          return null;
        }
        if (r.kind === "atomic_only") {
          if (!cls.isAtomic) {
            return {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} performs non-atomic access to dynamic atomic_only region "${r.name}" (param ${String(r.baseParam)} + [${String(r.base)}, ${String(r.base + r.size)}))`,
              funcIndex,
              offset: insn.offset,
            };
          }
          return null;
        }
        return {
          ok: false,
          code: "ownership-violation",
          message: `${insn.mnemonic} accesses dynamic thread_private region "${r.name}" at constant offset [${String(lo)}, ${String(hi)}) independent of tid`,
          funcIndex,
          offset: insn.offset,
        };
      }
    }
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} dynamic-base access param ${String(addrVal.param)} + [${String(lo)}, ${String(hi)}) lies outside all declared regions for param ${String(addrVal.param)}`,
      funcIndex,
      offset: insn.offset,
    };
  }

  // Case 2: `tid_scaled` with scale matching a static `thread_private` region starting at `base === effOffset`
  if (addrVal.kind === "tid_scaled") {
    for (let i = 0; i < spec.regions.length; i++) {
      const r = spec.regions[i]!;
      if (r.kind !== "thread_private" || r.baseParam !== undefined) continue;
      const stride = r.stride ?? 0;
      if (addrVal.scale !== stride) continue;
      const relOff = effOffset - r.base;
      const sliceEnd = relOff + cls.width;
      const worstHi = r.base + (spec.maxThreads - 1) * stride + sliceEnd;
      if (
        relOff >= 0 &&
        Number.isSafeInteger(sliceEnd) &&
        sliceEnd <= stride &&
        Number.isSafeInteger(worstHi) &&
        worstHi <= r.base + r.size &&
        worstHi <= memLimit
      ) {
        return null;
      }
    }
  }

  // Case 3: Constant / bounded interval address `[lo, hi)` (valid ONLY for static `shared_ro` reads and static `atomic_only` atomics!)
  if (addrVal.kind === "scalar" && addrVal.abs.kind === "int") {
    const lo = addrVal.abs.lo + effOffset;
    const hi = addrVal.abs.hi + effOffset + cls.width;
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi > memLimit || hi < lo) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} address [${String(lo)}, ${String(hi)}) wraps or exceeds memory bounds`,
        funcIndex,
        offset: insn.offset,
      };
    }
    for (let i = 0; i < spec.regions.length; i++) {
      const r = spec.regions[i]!;
      if (r.baseParam !== undefined) continue;
      if (lo >= r.base && hi <= r.base + r.size) {
        if (r.kind === "shared_ro") {
          if (cls.isWrite) {
            return {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} writes (plain or atomic) to shared_ro region "${r.name}" [${String(r.base)}, ${String(r.base + r.size)})`,
              funcIndex,
              offset: insn.offset,
            };
          }
          return null;
        }
        if (r.kind === "atomic_only") {
          if (!cls.isAtomic) {
            return {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} performs non-atomic access to atomic_only region "${r.name}" [${String(r.base)}, ${String(r.base + r.size)})`,
              funcIndex,
              offset: insn.offset,
            };
          }
          return null;
        }
        // A constant address inside `thread_private` is shared across ALL threads (not keyed by `tid`) -> data race!
        return {
          ok: false,
          code: "ownership-violation",
          message: `${insn.mnemonic} accesses thread_private region "${r.name}" at constant address [${String(lo)}, ${String(hi)}) independent of tid`,
          funcIndex,
          offset: insn.offset,
        };
      }
    }
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} access [${String(lo)}, ${String(hi)}) lies outside all declared ownership regions`,
      funcIndex,
      offset: insn.offset,
    };
  }

  return {
    ok: false,
    code: "ownership-violation",
    message: `${insn.mnemonic} memory address could not be statically proved within a declared ownership region`,
    funcIndex,
    offset: insn.offset,
  };
}

function checkBulkAccessOwnership(
  addrVal: OwnershipVal,
  lenVal: OwnershipVal,
  access: "read" | "write",
  spec: WasmOwnershipSpec,
  memLimit: number,
  funcIndex: number,
  insn: WasmInsn,
): WasmOwnershipResult | null {
  if (
    lenVal.kind !== "scalar" ||
    lenVal.abs.kind !== "int" ||
    lenVal.abs.lo < 0 ||
    !Number.isSafeInteger(lenVal.abs.hi) ||
    lenVal.abs.hi > memLimit
  ) {
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} ${access} length could not be statically proved bounded`,
      funcIndex,
      offset: insn.offset,
    };
  }
  const lenHi = lenVal.abs.hi;

  // Normalize `tid_scaled` as `private_addr(base=0, off=[0, 0])` for uniform checking.
  const effAddr: OwnershipVal =
    addrVal.kind === "tid_scaled"
      ? makePrivateAddr(undefined, 0, addrVal.scale, 0, 0, 16)
      : addrVal;

  if (effAddr.kind === "private_addr") {
    const totalMin = effAddr.base + effAddr.offMin;
    const totalMax = effAddr.base + effAddr.offMax;
    const totalEnd = totalMax + lenHi;
    if (!Number.isSafeInteger(totalMin) || !Number.isSafeInteger(totalMax) || !Number.isSafeInteger(totalEnd)) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} ${access} private address overflows safe integer bounds`,
        funcIndex,
        offset: insn.offset,
      };
    }
    for (let i = 0; i < spec.regions.length; i++) {
      const r = spec.regions[i]!;
      if (r.kind !== "thread_private") continue;
      if (r.baseParam !== effAddr.baseParam) continue;
      const stride = r.stride ?? 0;
      if (effAddr.stride !== stride) continue;
      const inByTotal = totalMin >= r.base && totalMin < r.base + r.size;
      const inByBase = effAddr.base >= r.base && effAddr.base < r.base + r.size;
      if (!inByTotal && !inByBase) continue;
      const sliceMin = totalMin - r.base;
      const sliceEnd = totalEnd - r.base;
      const worstHi = r.base + (spec.maxThreads - 1) * stride + sliceEnd;
      if (
        sliceMin >= 0 &&
        sliceEnd <= stride &&
        Number.isSafeInteger(worstHi) &&
        worstHi <= r.base + r.size &&
        worstHi <= memLimit
      ) {
        return null;
      }
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} ${access} violates thread_private slice bounds for "${r.name}" (relative [${String(sliceMin)}, ${String(sliceEnd)}) must lie within [0, ${String(stride)}))`,
        funcIndex,
        offset: insn.offset,
      };
    }
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} ${access} private address (base=${String(effAddr.base)}, stride=${String(effAddr.stride)}) matches no declared thread_private region`,
      funcIndex,
      offset: insn.offset,
    };
  }

  if (effAddr.kind === "param_addr") {
    const lo = effAddr.offMin;
    const hi = effAddr.offMax + lenHi;
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi > memLimit || hi < lo) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} ${access} dynamic-base range [${String(lo)}, ${String(hi)}) from param ${String(effAddr.param)} wraps or exceeds memory bounds`,
        funcIndex,
        offset: insn.offset,
      };
    }
    for (let i = 0; i < spec.regions.length; i++) {
      const r = spec.regions[i]!;
      if (r.baseParam !== effAddr.param) continue;
      if (lo >= r.base && hi <= r.base + r.size) {
        if (r.kind === "shared_ro") {
          if (access === "write") {
            return {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} writes to dynamic shared_ro region "${r.name}"`,
              funcIndex,
              offset: insn.offset,
            };
          }
          return null;
        }
        if (r.kind === "atomic_only") {
          return {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} performs non-atomic ${access} on dynamic atomic_only region "${r.name}"`,
            funcIndex,
            offset: insn.offset,
          };
        }
        return {
          ok: false,
          code: "ownership-violation",
          message: `${insn.mnemonic} accesses dynamic thread_private region "${r.name}" at constant offset [${String(lo)}, ${String(hi)}) independent of tid`,
          funcIndex,
          offset: insn.offset,
        };
      }
    }
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} ${access} dynamic-base range param ${String(effAddr.param)} + [${String(lo)}, ${String(hi)}) lies outside all declared regions`,
      funcIndex,
      offset: insn.offset,
    };
  }

  if (effAddr.kind === "scalar" && effAddr.abs.kind === "int") {
    const lo = effAddr.abs.lo;
    const hi = effAddr.abs.hi + lenHi;
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi > memLimit || hi < lo) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} ${access} range [${String(lo)}, ${String(hi)}) wraps or exceeds memory bounds`,
        funcIndex,
        offset: insn.offset,
      };
    }
    for (let i = 0; i < spec.regions.length; i++) {
      const r = spec.regions[i]!;
      if (r.baseParam !== undefined) continue;
      if (lo >= r.base && hi <= r.base + r.size) {
        if (r.kind === "shared_ro") {
          if (access === "write") {
            return {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} writes to shared_ro region "${r.name}" [${String(r.base)}, ${String(r.base + r.size)})`,
              funcIndex,
              offset: insn.offset,
            };
          }
          return null;
        }
        if (r.kind === "atomic_only") {
          return {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} performs non-atomic ${access} on atomic_only region "${r.name}" [${String(r.base)}, ${String(r.base + r.size)})`,
            funcIndex,
            offset: insn.offset,
          };
        }
        return {
          ok: false,
          code: "ownership-violation",
          message: `${insn.mnemonic} accesses thread_private region "${r.name}" at constant address [${String(lo)}, ${String(hi)}) independent of tid`,
          funcIndex,
          offset: insn.offset,
        };
      }
    }
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} ${access} range [${String(lo)}, ${String(hi)}) lies outside all declared ownership regions`,
      funcIndex,
      offset: insn.offset,
    };
  }

  return {
    ok: false,
    code: "ownership-violation",
    message: `${insn.mnemonic} ${access} address could not be statically proved within a declared ownership region`,
    funcIndex,
    offset: insn.offset,
  };
}

function refineLocalsFromPrivateCmp(
  locals: OwnershipVal[],
  cmp: PrivateCmpMeta,
  truth: boolean,
  localVersions: readonly number[],
): void {
  const effOp = truth ? cmp.op : negateCmpOp(cmp.op);
  const refineOne = (
    localIdx: number,
    expectedVer: number,
    localOff: number,
    minBound: number | null,
    maxBound: number | null,
  ): void => {
    if (localIdx < 0 || localIdx >= locals.length || localVersions[localIdx] !== expectedVer) return;
    const cur = locals[localIdx]!;
    if (cmp.baseKind === "private_addr" && cur.kind === "private_addr") {
      if (cur.baseParam !== cmp.baseParam || cur.stride !== cmp.stride) return;
      let totMin = cur.base + cur.offMin;
      let totMax = cur.base + cur.offMax;
      if (minBound !== null) {
        const adj = minBound - localOff;
        if (adj > totMin) totMin = adj;
      }
      if (maxBound !== null) {
        const adj = maxBound - localOff;
        if (adj < totMax) totMax = adj;
      }
      if (totMin < 0 || totMin > totMax) return;
      const tightened = tightenBoundsByAlign(totMin, totMax, cur.offAlign);
      const newBase = Math.min(cur.base, tightened.lo);
      locals[localIdx] = makePrivateAddr(
        cur.baseParam,
        newBase,
        cur.stride,
        tightened.lo - newBase,
        tightened.hi - newBase,
        cur.offAlign,
      );
    } else if (cmp.baseKind === "param_addr" && cur.kind === "param_addr") {
      if (cur.param !== cmp.baseParam) return;
      let lo = cur.offMin;
      let hi = cur.offMax;
      if (minBound !== null) {
        const adj = minBound - localOff;
        if (adj > lo) lo = adj;
      }
      if (maxBound !== null) {
        const adj = maxBound - localOff;
        if (adj < hi) hi = adj;
      }
      if (lo < 0 || lo > hi) return;
      const tightened = tightenBoundsByAlign(lo, hi, cur.offAlign);
      locals[localIdx] = makeParamAddr(cur.param, tightened.lo, tightened.hi, cur.offAlign);
    }
  };

  if (effOp === 0x49) {
    // lhs <u rhs
    refineOne(cmp.lhsLocal, cmp.lhsVersion, cmp.lhsOffset, null, cmp.rhsOffMax - 1);
    refineOne(cmp.rhsLocal, cmp.rhsVersion, cmp.rhsOffset, cmp.lhsOffMin + 1, null);
  } else if (effOp === 0x4d) {
    // lhs <=u rhs
    refineOne(cmp.lhsLocal, cmp.lhsVersion, cmp.lhsOffset, null, cmp.rhsOffMax);
    refineOne(cmp.rhsLocal, cmp.rhsVersion, cmp.rhsOffset, cmp.lhsOffMin, null);
  } else if (effOp === 0x4b) {
    // lhs >u rhs
    refineOne(cmp.lhsLocal, cmp.lhsVersion, cmp.lhsOffset, cmp.rhsOffMin + 1, null);
    refineOne(cmp.rhsLocal, cmp.rhsVersion, cmp.rhsOffset, null, cmp.lhsOffMax - 1);
  } else if (effOp === 0x4f) {
    // lhs >=u rhs
    refineOne(cmp.lhsLocal, cmp.lhsVersion, cmp.lhsOffset, cmp.rhsOffMin, null);
    refineOne(cmp.rhsLocal, cmp.rhsVersion, cmp.rhsOffset, null, cmp.lhsOffMax);
  } else if (effOp === 0x46) {
    // lhs == rhs
    refineOne(cmp.lhsLocal, cmp.lhsVersion, cmp.lhsOffset, cmp.rhsOffMin, cmp.rhsOffMax);
    refineOne(cmp.rhsLocal, cmp.rhsVersion, cmp.rhsOffset, cmp.lhsOffMin, cmp.lhsOffMax);
  } else if (effOp === 0x47) {
    // lhs != rhs
    if (cmp.rhsOffMin === cmp.rhsOffMax) {
      if (cmp.lhsOffMin === cmp.rhsOffMin) {
        refineOne(cmp.lhsLocal, cmp.lhsVersion, cmp.lhsOffset, cmp.rhsOffMin + 1, null);
      } else if (cmp.lhsOffMax === cmp.rhsOffMin) {
        refineOne(cmp.lhsLocal, cmp.lhsVersion, cmp.lhsOffset, null, cmp.rhsOffMin - 1);
      }
    }
    if (cmp.lhsOffMin === cmp.lhsOffMax) {
      if (cmp.rhsOffMin === cmp.lhsOffMin) {
        refineOne(cmp.rhsLocal, cmp.rhsVersion, cmp.rhsOffset, cmp.lhsOffMin + 1, null);
      } else if (cmp.rhsOffMax === cmp.lhsOffMin) {
        refineOne(cmp.rhsLocal, cmp.rhsVersion, cmp.rhsOffset, null, cmp.lhsOffMin - 1);
      }
    }
  }
}

type FuncCfgInfo = {
  readonly blockEndPc: ReadonlyMap<number, number>;
  readonly ifElsePc: ReadonlyMap<number, number>;
  readonly loopHasBackEdge: ReadonlySet<number>;
  readonly loopMutatedLocals: ReadonlyMap<number, ReadonlySet<number>>;
  readonly loopThresholds: ReadonlyMap<number, readonly number[]>;
};

const MAX_LOOP_THRESHOLDS = 64;

function analyzeFuncCfg(
  insns: readonly WasmInsn[],
  spec: WasmOwnershipSpec,
  workBudget: OwnershipWorkBudget,
): FuncCfgInfo | null {
  if (!chargeWork(workBudget, 1 + insns.length)) return null;
  const blockEndPc = new Map<number, number>();
  const ifElsePc = new Map<number, number>();
  const loopHasBackEdge = new Set<number>();
  const loopMutatedLocals = new Map<number, Set<number>>();
  const loopThresholdSets = new Map<number, Set<number>>();

  type ScanFrame = { readonly op: number; readonly startPc: number };
  const stack: ScanFrame[] = [];
  const activeLoopPcs: number[] = [];

  const markTargetDepth = (depth: number): void => {
    const idx = stack.length - 1 - depth;
    if (idx >= 0) {
      const f = stack[idx]!;
      if (f.op === 0x03) loopHasBackEdge.add(f.startPc);
    }
  };

  const addThresholdToLoops = (v: number): void => {
    if (!Number.isSafeInteger(v) || v < 0) return;
    for (let li = 0; li < activeLoopPcs.length; li++) {
      const set = loopThresholdSets.get(activeLoopPcs[li] as number)!;
      if (set.size < MAX_LOOP_THRESHOLDS) {
        set.add(v);
        if (v > 0 && set.size < MAX_LOOP_THRESHOLDS) set.add(v - 1);
      }
    }
  };

  for (let pc = 0; pc < insns.length; pc++) {
    const insn = insns[pc] as WasmInsn;
    const op = insn.opcode;
    if (op === 0x02 || op === 0x03 || op === 0x04) {
      stack.push({ op, startPc: pc });
      if (op === 0x03) {
        activeLoopPcs.push(pc);
        loopMutatedLocals.set(pc, new Set<number>());
        loopThresholdSets.set(pc, new Set<number>());
      }
    } else if (op === 0x05) {
      if (stack.length > 0 && stack[stack.length - 1]!.op === 0x04) {
        ifElsePc.set(stack[stack.length - 1]!.startPc, pc);
      }
    } else if (op === 0x0b) {
      const top = stack.pop();
      if (top !== undefined) {
        blockEndPc.set(top.startPc, pc);
        if (top.op === 0x03) {
          activeLoopPcs.pop();
        }
      }
    } else if ((op === 0x0c || op === 0x0d) && insn.imm.kind === "u32") {
      markTargetDepth(insn.imm.value);
    } else if (op === 0x0e && insn.imm.kind === "br_table") {
      if (!chargeWork(workBudget, insn.imm.targets.length + 1)) return null;
      for (let ti = 0; ti < insn.imm.targets.length; ti++) {
        markTargetDepth(insn.imm.targets[ti] as number);
      }
      markTargetDepth(insn.imm.defaultTarget);
    } else if ((op === 0x21 || op === 0x22) && insn.imm.kind === "u32") {
      const loc = insn.imm.value;
      for (let li = 0; li < activeLoopPcs.length; li++) {
        loopMutatedLocals.get(activeLoopPcs[li] as number)!.add(loc);
      }
    } else if (activeLoopPcs.length > 0 && ((op >= 0x46 && op <= 0x4f) || (op >= 0x51 && op <= 0x5a))) {
      // Collect constant comparison operands right before this comparison (`i32.const` / `i64.const`).
      if (pc >= 1) {
        const prev = insns[pc - 1] as WasmInsn;
        if (prev.opcode === 0x41 && prev.imm.kind === "i32") {
          addThresholdToLoops(prev.imm.value >>> 0);
        } else if (prev.opcode === 0x42 && prev.imm.kind === "i64" && prev.imm.hi >= 0 && prev.imm.hi <= SAFE_U64_MAX_HI32) {
          addThresholdToLoops((prev.imm.hi >>> 0) * 4294967296 + (prev.imm.lo >>> 0));
        }
      }
      if (pc >= 2) {
        const prev2 = insns[pc - 2] as WasmInsn;
        if (prev2.opcode === 0x41 && prev2.imm.kind === "i32") {
          addThresholdToLoops(prev2.imm.value >>> 0);
        } else if (prev2.opcode === 0x42 && prev2.imm.kind === "i64" && prev2.imm.hi >= 0 && prev2.imm.hi <= SAFE_U64_MAX_HI32) {
          addThresholdToLoops((prev2.imm.hi >>> 0) * 4294967296 + (prev2.imm.lo >>> 0));
        }
      }
    }
  }

  // Sort each loop's comparison-derived thresholds ascending (avoiding unrelated region constants that delay widening).
  const loopThresholds = new Map<number, number[]>();
  for (const [lpc, set] of loopThresholdSets.entries()) {
    const sorted: number[] = [];
    for (const v of set) sorted.push(v);
    sorted.sort((a, b) => a - b);
    loopThresholds.set(lpc, sorted);
  }

  return { blockEndPc, ifElsePc, loopHasBackEdge, loopMutatedLocals, loopThresholds };
}

type FuncOwnershipFailureReason = "hard" | "upgradeable" | "needs_tid" | "needs_base";

type FuncOwnershipOutcome =
  | {
      readonly ok: true;
      readonly checkedMemOps: number;
    }
  | {
      readonly ok: false;
      readonly reason: FuncOwnershipFailureReason;
      readonly neededBaseParam?: number;
      readonly result: WasmOwnershipResult;
    };

type FuncOwnershipContext = {
  readonly mod: WasmDecodedModule;
  readonly body: WasmDecodedCodeBody;
  readonly codeIdx: number;
  readonly spec: WasmOwnershipSpec;
  readonly profile: WasmProfile;
  readonly addrLimit: number;
  readonly isMemory64: boolean;
  readonly importedFuncs: number;
  readonly tableAnalysis: OwnershipTableAnalysis;
  readonly analyzedCodeSet: ReadonlySet<number>;
  readonly reqTidByCode: ReadonlyMap<number, boolean>;
  readonly reqBaseByCode: ReadonlyMap<number, ReadonlySet<number>>;
  readonly hasTid: boolean;
  readonly activeBaseParams: ReadonlySet<number>;
  readonly cfg: FuncCfgInfo;
  readonly workBudget: OwnershipWorkBudget;
  readonly reportedWorkLimit: number;
};

const MAX_LOOP_FIXPOINT_ROUNDS = 6;
const MAX_FUNC_LOOP_RETRIES = 64;

function isUpgradeableViolationMessage(msg: string): boolean {
  return (
    msg.includes("could not be statically proved") ||
    msg.includes("matches no declared thread_private region") ||
    msg.includes("lies outside all declared") ||
    msg.includes("independent of tid") ||
    msg.includes("wraps or exceeds memory bounds")
  );
}

function verifySingleFuncOwnership(ctx: FuncOwnershipContext): FuncOwnershipOutcome {
  const {
    mod,
    body,
    codeIdx,
    spec,
    profile,
    addrLimit,
    isMemory64,
    importedFuncs,
    tableAnalysis,
    analyzedCodeSet,
    reqTidByCode,
    reqBaseByCode,
    hasTid,
    activeBaseParams,
    cfg,
    workBudget,
    reportedWorkLimit,
  } = ctx;

  const typeIdx = mod.functions[codeIdx];
  const ft = typeIdx !== undefined ? mod.types[typeIdx] : undefined;
  if (ft === undefined) {
    return {
      ok: false,
      reason: "hard",
      result: {
        ok: false,
        code: "ownership-violation",
        message: `missing function type for code body ${String(body.funcIndex)}`,
        funcIndex: body.funcIndex,
        offset: body.bodyOffset,
      },
    };
  }

  const expectedAddrType: WasmValType = profile.memory.addressType;
  const addrWidth: 32 | 64 = isMemory64 ? 64 : 32;
  if (hasTid) {
    if (spec.tidParam >= ft.params.length) {
      return {
        ok: false,
        reason: "hard",
        result: {
          ok: false,
          code: "ownership-violation",
          message: `function ${String(body.funcIndex)} has ${String(ft.params.length)} params, missing tid_param ${String(spec.tidParam)}`,
          funcIndex: body.funcIndex,
          offset: body.bodyOffset,
        },
      };
    }
    if (ft.params[spec.tidParam] !== expectedAddrType) {
      return {
        ok: false,
        reason: "hard",
        result: {
          ok: false,
          code: "ownership-violation",
          message: `function ${String(body.funcIndex)} tid_param ${String(spec.tidParam)} has type ${String(ft.params[spec.tidParam])}, expected ${expectedAddrType}`,
          funcIndex: body.funcIndex,
          offset: body.bodyOffset,
        },
      };
    }
  }
  for (const bp of activeBaseParams) {
    if (bp >= ft.params.length) {
      return {
        ok: false,
        reason: "hard",
        result: {
          ok: false,
          code: "ownership-violation",
          message: `function ${String(body.funcIndex)} has ${String(ft.params.length)} params, missing dynamic base_param ${String(bp)}`,
          funcIndex: body.funcIndex,
          offset: body.bodyOffset,
        },
      };
    }
    if (ft.params[bp] !== expectedAddrType) {
      return {
        ok: false,
        reason: "hard",
        result: {
          ok: false,
          code: "ownership-violation",
          message: `function ${String(body.funcIndex)} base_param ${String(bp)} has type ${String(ft.params[bp])}, expected ${expectedAddrType}`,
          funcIndex: body.funcIndex,
          offset: body.bodyOffset,
        },
      };
    }
  }

  if (!chargeWork(workBudget, body.locals.length)) {
    return {
      ok: false,
      reason: "hard",
      result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, body.bodyOffset),
    };
  }
  const localTypes: WasmValType[] = [];
  for (let pi = 0; pi < ft.params.length; pi++) {
    localTypes.push(ft.params[pi]!);
  }
  let totalLocals = ft.params.length;
  for (let li = 0; li < body.locals.length; li++) {
    const grp = body.locals[li]!;
    totalLocals += grp.count;
    if (totalLocals > profile.maxLocals) {
      return {
        ok: false,
        reason: "hard",
        result: {
          ok: false,
          code: "ownership-budget-exceeded",
          message: `function ${String(body.funcIndex)} declares >${String(profile.maxLocals)} locals, exceeding profile budget`,
          funcIndex: body.funcIndex,
          offset: body.bodyOffset,
        },
      };
    }
    for (let k = 0; k < grp.count; k++) {
      localTypes.push(grp.valType);
    }
  }
  if (!chargeWork(workBudget, totalLocals)) {
    return {
      ok: false,
      reason: "hard",
      result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, body.bodyOffset),
    };
  }

  const locals: OwnershipVal[] = [];
  const localVersions: number[] = [];
  const scratchAbs: AbsVal[] = [];
  for (let li = 0; li < totalLocals; li++) {
    const lt = localTypes[li]!;
    localVersions.push(0);
    scratchAbs.push(lt === "i64" ? makeTop(64) : makeTop(32));
    if (hasTid && li === spec.tidParam) {
      locals.push({ kind: "tid" });
    } else if (activeBaseParams.has(li)) {
      locals.push(makeParamAddr(li, 0, 0, 16));
    } else if (li < ft.params.length) {
      locals.push(lt === "i64" ? TOP_VAL64 : TOP_VAL);
    } else if (lt === "i64") {
      locals.push(makeScalarVal(makeConst64(0)));
    } else if (lt === "i32") {
      locals.push(makeScalarVal(makeConst(0)));
    } else {
      locals.push(TOP_VAL);
    }
  }

  const setLocalVal = (li: number, v: OwnershipVal): void => {
    if (li < 0 || li >= locals.length) return;
    localVersions[li] = (localVersions[li] as number) + 1;
    locals[li] = clearLocalTag(v);
  };

  const getLocalVal = (li: number): OwnershipVal => {
    if (li < 0 || li >= locals.length) return TOP_VAL;
    const v = locals[li]!;
    const ver = localVersions[li] as number;
    if (v.kind === "scalar") {
      const c = cloneAbs(v.abs);
      c.localIdx = li;
      c.localVersion = ver;
      c.localOffset = 0;
      return makeScalarVal(c, v.ptrCmp);
    }
    if (v.kind === "private_addr") {
      return makePrivateAddr(v.baseParam, v.base, v.stride, v.offMin, v.offMax, v.offAlign, li, ver, 0);
    }
    if (v.kind === "param_addr") {
      return makeParamAddr(v.param, v.offMin, v.offMax, v.offAlign, li, ver, 0);
    }
    return v;
  };

  const collectCmpTouched = (cmp: CmpMeta, out: number[]): void => {
    const add = (idx: number): void => {
      if (idx >= 0 && idx < locals.length && out.indexOf(idx) < 0) out.push(idx);
    };
    add(cmp.lhsLocal);
    add(cmp.rhsLocal);
    if (cmp.alignGuard !== undefined && cmp.alignGuard !== null) add(cmp.alignGuard.localIdx);
    if (cmp.lhsSumMeta !== undefined && cmp.lhsSumMeta !== null) {
      add(cmp.lhsSumMeta.aLocal);
      add(cmp.lhsSumMeta.bLocal);
    }
    if (cmp.rhsSumMeta !== undefined && cmp.rhsSumMeta !== null) {
      add(cmp.rhsSumMeta.aLocal);
      add(cmp.rhsSumMeta.bLocal);
    }
    if (cmp.lhsSubFromMeta !== undefined && cmp.lhsSubFromMeta !== null) add(cmp.lhsSubFromMeta.subLocal);
    if (cmp.rhsSubFromMeta !== undefined && cmp.rhsSubFromMeta !== null) add(cmp.rhsSubFromMeta.subLocal);
  };

  const applyCondRefinement = (
    targetLocals: OwnershipVal[],
    targetRel: RelState,
    cond: OwnershipVal,
    truth: boolean,
    versions: readonly number[],
  ): void => {
    if (cond.kind !== "scalar") return;
    if (cond.ptrCmp !== null) {
      refineLocalsFromPrivateCmp(targetLocals, cond.ptrCmp, truth, versions);
    }
    const cmps: CmpMeta[] = [];
    if (cond.abs.cmp !== null) {
      cmps.push(cond.abs.cmp);
    }
    if (cond.abs.compoundCmps !== undefined && cond.abs.compoundCmps.length > 0) {
      if ((truth && cond.abs.compoundOp === "and") || (!truth && cond.abs.compoundOp === "or")) {
        for (let ci = 0; ci < cond.abs.compoundCmps.length; ci++) {
          cmps.push(cond.abs.compoundCmps[ci]!);
        }
      }
    }
    if (cmps.length > 0) {
      const touched: number[] = [];
      for (let ci = 0; ci < cmps.length; ci++) {
        collectCmpTouched(cmps[ci]!, touched);
      }
      for (let ti = 0; ti < touched.length; ti++) {
        const idx = touched[ti] as number;
        const lv = targetLocals[idx]!;
        if (lv.kind === "scalar") {
          const c = cloneAbs(lv.abs);
          c.localIdx = idx;
          c.localVersion = versions[idx] as number;
          c.localOffset = 0;
          scratchAbs[idx] = c;
        } else {
          scratchAbs[idx] = localTypes[idx] === "i64" ? makeTop(64) : makeTop(32);
        }
      }
      for (let ci = 0; ci < cmps.length; ci++) {
        refineLocalsFromCmp(scratchAbs, cmps[ci]!, truth, -1, addrLimit, versions, false, null, versions, targetRel);
      }
      for (let ti = 0; ti < touched.length; ti++) {
        const idx = touched[ti] as number;
        if (targetLocals[idx]!.kind === "scalar") {
          targetLocals[idx] = makeScalarVal(tightenIntAbsByAlign(scratchAbs[idx]!));
        }
      }
    } else if (
      cond.ptrCmp === null &&
      cond.abs.localIdx >= 0 &&
      cond.abs.localOffset === 0 &&
      cond.abs.localVersion === versions[cond.abs.localIdx]
    ) {
      const idx = cond.abs.localIdx;
      const lv = targetLocals[idx]!;
      if (lv.kind === "scalar") {
        const w = lv.abs.width;
        const maxB = w === 64 ? WASM_SAFE_U64_MAX : WASM_U32_MAX;
        if (!truth) {
          targetLocals[idx] = makeScalarVal(w === 64 ? makeConst64(0) : makeConst(0));
        } else if (lv.abs.kind === "int") {
          const nextLo = lv.abs.lo < 1 ? 1 : lv.abs.lo;
          if (nextLo <= lv.abs.hi) {
            const c = cloneAbs(lv.abs);
            c.lo = nextLo;
            targetLocals[idx] = makeScalarVal(tightenIntAbsByAlign(c));
          }
        } else {
          targetLocals[idx] = makeScalarVal(makeIntW(w, 1, maxB));
        }
      }
    }
  };

  // Precompute the highest declared `(base + size)` per dynamic `base_param`: under the host
  // non-wrapping assumption `[shared_param_p + r.base, shared_param_p + r.base + r.size) <= addrLimit`,
  // `shared_param_p <= addrLimit - maxRegionEndByParam.get(p)`.
  const maxRegionEndByParam = new Map<number, number>();
  for (let i = 0; i < spec.regions.length; i++) {
    const r = spec.regions[i]!;
    if (r.baseParam !== undefined) {
      const end = r.base + r.size;
      const prev = maxRegionEndByParam.get(r.baseParam) ?? 0;
      if (end > prev) maxRegionEndByParam.set(r.baseParam, end);
    }
  }
  const uAddrMax = isMemory64 ? WASM_SAFE_U64_MAX : U32_LIMIT - 1;

  const checkParamAddWrapSafe = (param: number, offMax: number): boolean => {
    if (!Number.isSafeInteger(offMax) || offMax < 0 || offMax > addrLimit || offMax > uAddrMax) return false;
    const regionEnd = maxRegionEndByParam.get(param);
    if (regionEnd === undefined) return false;
    const maxParam = addrLimit - regionEnd;
    if (!Number.isSafeInteger(maxParam) || maxParam < 0) return false;
    const worst = maxParam + offMax;
    return Number.isSafeInteger(worst) && worst <= uAddrMax;
  };

  const checkPrivateAddWrapSafe = (
    baseParam: number | undefined,
    stride: number,
    totalMax: number,
  ): boolean => {
    if (!Number.isSafeInteger(stride) || stride <= 0) return false;
    if (!Number.isSafeInteger(totalMax) || totalMax < 0 || totalMax > addrLimit || totalMax > uAddrMax) return false;
    const tidSpan = (spec.maxThreads - 1) * stride;
    if (!Number.isSafeInteger(tidSpan) || tidSpan < 0) return false;
    if (baseParam === undefined) {
      const worst = tidSpan + totalMax;
      return Number.isSafeInteger(worst) && worst <= addrLimit && worst <= uAddrMax;
    }
    const regionEnd = maxRegionEndByParam.get(baseParam);
    if (regionEnd === undefined) return false;
    const maxParam = addrLimit - regionEnd;
    if (!Number.isSafeInteger(maxParam) || maxParam < 0) return false;
    const worst = maxParam + tidSpan + totalMax;
    return Number.isSafeInteger(worst) && worst <= uAddrMax;
  };

  const isAddrNonWrapping = (v: PrivateAddrOwnershipVal | ParamAddrOwnershipVal): boolean => {
    if (v.kind === "private_addr") {
      if (v.base + v.offMin < 0 || v.offMin > v.offMax) return false;
      return checkPrivateAddWrapSafe(v.baseParam, v.stride, v.base + v.offMax);
    }
    if (v.offMin < 0 || v.offMin > v.offMax) return false;
    return checkParamAddWrapSafe(v.param, v.offMax);
  };

  type CtrlFrame = {
    readonly op: number;
    readonly startPc: number;
    readonly entryDead: boolean;
    readonly savedLocals: OwnershipVal[];
    readonly savedRel: RelState;
    thenLocals: OwnershipVal[] | null;
    thenRel: RelState | null;
    thenDead: boolean;
    thenResults: OwnershipVal[] | null;
    hasElse: boolean;
    exitLocals: OwnershipVal[] | null;
    exitRel: RelState | null;
    exitResults: OwnershipVal[] | null;
    backEdges: OwnershipVal[][] | null;
    readonly stackDepth: number;
    readonly resultCount: number;
    readonly savedParams: OwnershipVal[] | null;
  };

  const vstack: OwnershipVal[] = [];
  const ctrlStack: CtrlFrame[] = [];
  let relState: RelState = makeRelState();
  let dead = false;
  let checkedMemOps = 0;
  let funcLoopRetries = MAX_FUNC_LOOP_RETRIES;

  const currentMinDepth = (): number =>
    ctrlStack.length > 0 ? (ctrlStack[ctrlStack.length - 1] as CtrlFrame).stackDepth : 0;

  const peekTopK = (k: number, minD: number): OwnershipVal[] => {
    const out: OwnershipVal[] = [];
    for (let i = 0; i < k; i++) {
      const idx = vstack.length - k + i;
      out.push(idx >= minD && idx >= 0 ? (vstack[idx] as OwnershipVal) : TOP_VAL);
    }
    return out;
  };

  const joinResultVecs = (a: OwnershipVal[] | null, b: OwnershipVal[] | null, count: number): OwnershipVal[] | null => {
    if (count <= 0) return null;
    if (a === null) return b !== null ? b.slice() : null;
    if (b === null) return a;
    const out: OwnershipVal[] = new Array<OwnershipVal>(count);
    for (let i = 0; i < count; i++) {
      out[i] = joinVal(a[i] ?? TOP_VAL, b[i] ?? TOP_VAL);
    }
    return out;
  };

  const mergeBranchToLabel = (
    depth: number,
    branchLocals: OwnershipVal[],
    branchRel: RelState,
    minD: number,
    minRecordFrameIdx: number,
  ): boolean => {
    const targetIdx = ctrlStack.length - 1 - depth;
    if (targetIdx < 0 || targetIdx < minRecordFrameIdx) return true;
    const frame = ctrlStack[targetIdx] as CtrlFrame;
    if (!chargeWork(workBudget, locals.length)) return false;
    if (frame.op === 0x03) {
      if (frame.backEdges !== null) {
        frame.backEdges.push(branchLocals.slice());
      }
      return true;
    }
    if (frame.exitLocals === null) {
      frame.exitLocals = branchLocals.slice();
      frame.exitRel = cloneRelState(branchRel, localVersions);
    } else {
      for (let li = 0; li < locals.length; li++) {
        frame.exitLocals[li] = joinVal(frame.exitLocals[li] as OwnershipVal, branchLocals[li] as OwnershipVal);
      }
      frame.exitRel = frame.exitRel !== null ? joinRelState(frame.exitRel, branchRel) : cloneRelState(branchRel, localVersions);
    }
    if (frame.resultCount > 0) {
      const carried = peekTopK(frame.resultCount, minD);
      frame.exitResults = joinResultVecs(frame.exitResults, carried, frame.resultCount);
    }
    return true;
  };

  const checkCalleeTargets = (
    candidateFuncIndices: readonly number[],
    argVals: readonly OwnershipVal[],
    insn: WasmInsn,
    checkMemOps: boolean,
  ): FuncOwnershipOutcome | null => {
    if (!chargeWork(workBudget, candidateFuncIndices.length)) {
      return {
        ok: false,
        reason: "hard",
        result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
      };
    }
    for (let ci = 0; ci < candidateFuncIndices.length; ci++) {
      const calleeIdx = candidateFuncIndices[ci] as number;
      const calleeDefIdx = calleeIdx - importedFuncs;
      if (calleeDefIdx < 0 || calleeDefIdx >= mod.functions.length) {
        return {
          ok: false,
          reason: "hard",
          result: {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} to imported or out-of-range func ${String(calleeIdx)} is disallowed under static race-freedom verification`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          },
        };
      }
      if (!analyzedCodeSet.has(calleeDefIdx)) {
        return {
          ok: false,
          reason: "hard",
          result: {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} target func ${String(calleeIdx)} is outside the verified reachable set`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          },
        };
      }
      if (!checkMemOps) continue;
      const calleeNeedsTid = reqTidByCode.get(calleeDefIdx) === true;
      if (calleeNeedsTid) {
        if (spec.tidParam >= argVals.length) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} to func ${String(calleeIdx)} lacks tid_param ${String(spec.tidParam)}`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        if (argVals[spec.tidParam]!.kind !== "tid") {
          return {
            ok: false,
            reason: hasTid ? "hard" : "needs_tid",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} to func ${String(calleeIdx)} does not forward immutable worker tid in parameter ${String(spec.tidParam)}`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
      }
      const calleeBaseParams = reqBaseByCode.get(calleeDefIdx);
      if (calleeBaseParams !== undefined) {
        for (const bp of calleeBaseParams) {
          if (bp >= argVals.length) {
            return {
              ok: false,
              reason: "hard",
              result: {
                ok: false,
                code: "ownership-violation",
                message: `${insn.mnemonic} to func ${String(calleeIdx)} lacks dynamic base_param ${String(bp)}`,
                funcIndex: body.funcIndex,
                offset: insn.offset,
              },
            };
          }
          const av = argVals[bp]!;
          if (av.kind !== "param_addr" || av.param !== bp || av.offMin !== 0 || av.offMax !== 0) {
            return {
              ok: false,
              reason: activeBaseParams.has(bp) ? "hard" : "needs_base",
              neededBaseParam: bp,
              result: {
                ok: false,
                code: "ownership-violation",
                message: `${insn.mnemonic} to func ${String(calleeIdx)} does not forward immutable dynamic base_param ${String(bp)} verbatim`,
                funcIndex: body.funcIndex,
                offset: insn.offset,
              },
            };
          }
        }
      }
    }
    return null;
  };

  const runRange = (
    startPc: number,
    endPc: number,
    checkMemOps: boolean,
    minRecordFrameIdx: number,
  ): FuncOwnershipOutcome | null => {
    for (let ii = startPc; ii <= endPc; ii++) {
      const insn = body.insns[ii] as WasmInsn;
      if (!chargeWork(workBudget, 1)) {
        return {
          ok: false,
          reason: "hard",
          result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
        };
      }
      const op = insn.opcode;
      const minD = currentMinDepth();

      // Always refuse `memory.grow` (0x40) and `memory.init` (0xfc 0x08) unconditionally.
      if (op === 0x40) {
        return {
          ok: false,
          reason: "hard",
          result: {
            ok: false,
            code: "ownership-violation",
            message: "memory.grow is disallowed under static race-freedom verification",
            funcIndex: body.funcIndex,
            offset: insn.offset,
          },
        };
      }
      if (op === 0xfc && insn.subOpcode === 0x08) {
        return {
          ok: false,
          reason: "hard",
          result: {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} is disallowed under static race-freedom verification`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          },
        };
      }

      // Structured control flow: `block` (0x02), `loop` (0x03), `if` (0x04)
      if (op === 0x02 || op === 0x03 || op === 0x04) {
        if (ctrlStack.length >= 1024) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-budget-exceeded",
              message: "control-flow nesting depth exceeds unified limit (1024)",
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        const arity = resolveBlockTypeArity(insn, mod);
        if (arity === null) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} has invalid blocktype`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        const ctrlWork = arity.params * 2 + locals.length;
        if (!chargeWork(workBudget, ctrlWork)) {
          return {
            ok: false,
            reason: "hard",
            result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
          };
        }
        const condVal = op === 0x04 ? popVal(vstack, minD) : TOP_VAL;
        const entryParams: OwnershipVal[] = new Array<OwnershipVal>(arity.params);
        for (let pi = arity.params - 1; pi >= 0; pi--) {
          entryParams[pi] = popVal(vstack, minD);
        }
        const frameStackDepth = vstack.length;

        // Loop WITH back-edges: compute and verify sound post-fixpoint invariant!
        if (op === 0x03 && cfg.loopHasBackEdge.has(ii) && !dead) {
          const loopEndPc = cfg.blockEndPc.get(ii);
          if (loopEndPc !== undefined && loopEndPc <= endPc) {
            const mutated = cfg.loopMutatedLocals.get(ii) ?? new Set<number>();
            const baseThresholds = cfg.loopThresholds.get(ii) ?? [];
            const loopThresholds = baseThresholds.slice();
            // Include pointer-end values live on loop entry (e.g., `end = base + stride`) as candidate thresholds.
            for (let li = 0; li < locals.length; li++) {
              const lv = locals[li]!;
              if (lv.kind === "private_addr") {
                const totMax = lv.base + lv.offMax;
                loopThresholds.push(totMax);
                if (totMax > 0) loopThresholds.push(totMax - 1);
              } else if (lv.kind === "param_addr") {
                loopThresholds.push(lv.offMax);
                if (lv.offMax > 0) loopThresholds.push(lv.offMax - 1);
              }
            }
            loopThresholds.sort((a, b) => a - b);

            const entryLocals = locals.slice();
            const entryRel = cloneRelState(relState, localVersions);
            let candidate = entryLocals.slice();

            const pushLoopStackParams = (): void => {
              vstack.length = frameStackDepth;
              // Always widen loop-carried stack parameters to TOP (sound fixpoint across back-edges).
              for (let pi = 0; pi < arity.params; pi++) {
                vstack.push(TOP_VAL);
              }
            };

            const applyCandidate = (cand: readonly OwnershipVal[]): void => {
              for (let li = 0; li < locals.length; li++) {
                locals[li] = cand[li]!;
                localVersions[li] = (localVersions[li] as number) + 1;
              }
              relState = makeRelState();
              dead = false;
              pushLoopStackParams();
            };

            const loopFrameIdx = ctrlStack.length;
            const makeLoopFrame = (): CtrlFrame => ({
              op: 0x03,
              startPc: ii,
              entryDead: false,
              savedLocals: candidate.slice(),
              savedRel: makeRelState(),
              thenLocals: null,
              thenRel: null,
              thenDead: false,
              thenResults: null,
              hasElse: false,
              exitLocals: null,
              exitRel: null,
              exitResults: null,
              backEdges: [],
              stackDepth: frameStackDepth,
              resultCount: arity.results,
              savedParams: null,
            });

            if (mutated.size > 0) {
              let converged = false;
              const maxRounds = funcLoopRetries > 0 ? MAX_LOOP_FIXPOINT_ROUNDS : 0;
              if (maxRounds === 0) {
                for (const li of mutated) {
                  if (li < candidate.length && !(hasTid && li === spec.tidParam) && !activeBaseParams.has(li)) {
                    candidate[li] = localTypes[li] === "i64" ? TOP_VAL64 : TOP_VAL;
                  }
                }
                converged = true;
              }

              for (let round = 0; round < maxRounds && !converged; round++) {
                if (!chargeWork(workBudget, 1 + locals.length)) {
                  return {
                    ok: false,
                    reason: "hard",
                    result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
                  };
                }
                applyCandidate(candidate);
                const lf = makeLoopFrame();
                ctrlStack.push(lf);
                const err = runRange(ii + 1, loopEndPc - 1, false, loopFrameIdx);
                ctrlStack.pop();
                if (err !== null) return err;

                const backEdges = lf.backEdges!;
                let allSubsumed = true;
                for (let bi = 0; bi < backEdges.length && allSubsumed; bi++) {
                  const be = backEdges[bi]!;
                  for (const li of mutated) {
                    if (li >= locals.length) continue;
                    if (!isValSubsumed(be[li]!, candidate[li]!)) {
                      allSubsumed = false;
                      break;
                    }
                  }
                }
                if (allSubsumed) {
                  converged = true;
                  break;
                }

                funcLoopRetries -= 1;
                const nextCandidate = candidate.slice();
                const forceTop = round === maxRounds - 1 || funcLoopRetries <= 0;
                for (const li of mutated) {
                  if (li >= locals.length) continue;
                  if ((hasTid && li === spec.tidParam) || activeBaseParams.has(li)) continue;
                  let needsWiden = false;
                  let joined = candidate[li]!;
                  for (let bi = 0; bi < backEdges.length; bi++) {
                    const bv = backEdges[bi]![li]!;
                    if (!isValSubsumed(bv, candidate[li]!)) {
                      needsWiden = true;
                      joined = joinVal(joined, bv);
                    }
                  }
                  if (!needsWiden) continue;
                  if (forceTop) {
                    nextCandidate[li] = localTypes[li] === "i64" ? TOP_VAL64 : TOP_VAL;
                  } else {
                    nextCandidate[li] = widenValWithThresholds(
                      candidate[li]!,
                      joined,
                      loopThresholds,
                      addrLimit,
                      isMemory64,
                      spec.maxThreads,
                      maxRegionEndByParam,
                    );
                  }
                }
                candidate = nextCandidate;
              }

              // If threshold widening did not converge on the last round, ensure every mutated non-subsumed local is widened to TOP.
              if (!converged) {
                for (const li of mutated) {
                  if (li < candidate.length && !(hasTid && li === spec.tidParam) && !activeBaseParams.has(li)) {
                    candidate[li] = localTypes[li] === "i64" ? TOP_VAL64 : TOP_VAL;
                  }
                }
              }
            }

            // Final pass over the loop body with the verified sound post-fixpoint `candidate`!
            if (!chargeWork(workBudget, 1 + locals.length)) {
              return {
                ok: false,
                reason: "hard",
                result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
              };
            }
            applyCandidate(candidate);
            const finalFrame = makeLoopFrame();
            ctrlStack.push(finalFrame);
            const finalErr = runRange(ii + 1, loopEndPc - 1, checkMemOps, minRecordFrameIdx);
            ctrlStack.pop();
            if (finalErr !== null) return finalErr;

            // Defense-in-depth post-fixpoint verification on every live back-edge.
            const finalBackEdges = finalFrame.backEdges!;
            for (let bi = 0; bi < finalBackEdges.length; bi++) {
              const be = finalBackEdges[bi]!;
              for (const li of mutated) {
                if (li >= locals.length) continue;
                if (!isValSubsumed(be[li]!, candidate[li]!)) {
                  // Fallback sound re-check with all mutated locals widened to TOP.
                  const topCand = entryLocals.slice();
                  for (const mli of mutated) {
                    if (mli < topCand.length && !(hasTid && mli === spec.tidParam) && !activeBaseParams.has(mli)) {
                      topCand[mli] = localTypes[mli] === "i64" ? TOP_VAL64 : TOP_VAL;
                    }
                  }
                  applyCandidate(topCand);
                  const retryFrame = makeLoopFrame();
                  ctrlStack.push(retryFrame);
                  const retryErr = runRange(ii + 1, loopEndPc - 1, checkMemOps, minRecordFrameIdx);
                  ctrlStack.pop();
                  if (retryErr !== null) return retryErr;
                  break;
                }
              }
            }

            // Finish loop frame at `loopEndPc`: fallthrough (if live) carries loop results; `br` to loop jumped to header, not end.
            const fallResults = !dead && arity.results > 0 ? peekTopK(arity.results, frameStackDepth) : null;
            vstack.length = frameStackDepth;
            if (arity.results > 0) {
              for (let ri = 0; ri < arity.results; ri++) {
                vstack.push(fallResults !== null ? (fallResults[ri] ?? TOP_VAL) : TOP_VAL);
              }
            }
            for (let li = 0; li < locals.length; li++) {
              localVersions[li] = (localVersions[li] as number) + 1;
            }
            if (dead) {
              // Loop only exited via `br` to outer blocks; fallthrough is unreachable.
              relState = makeRelState();
            } else {
              relState = joinRelState(entryRel, relState);
            }
            ii = loopEndPc;
            continue;
          }
        }

        // Forward-only `block`, `if`, or back-edge-free `loop`:
        const elseLocals = locals.slice();
        const elseRel = cloneRelState(relState, localVersions);
        if (op === 0x04 && !dead) {
          applyCondRefinement(elseLocals, elseRel, condVal, false, localVersions);
          applyCondRefinement(locals, relState, condVal, true, localVersions);
        }
        if (op === 0x03) {
          for (let pi = 0; pi < arity.params; pi++) {
            vstack.push(cfg.loopHasBackEdge.has(ii) ? TOP_VAL : (entryParams[pi] as OwnershipVal));
          }
        } else {
          for (let pi = 0; pi < arity.params; pi++) {
            vstack.push(entryParams[pi] as OwnershipVal);
          }
        }
        ctrlStack.push({
          op,
          startPc: ii,
          entryDead: dead,
          savedLocals: elseLocals,
          savedRel: elseRel,
          thenLocals: null,
          thenRel: null,
          thenDead: false,
          thenResults: null,
          hasElse: false,
          exitLocals: null,
          exitRel: null,
          exitResults: null,
          backEdges: op === 0x03 ? [] : null,
          stackDepth: frameStackDepth,
          resultCount: arity.results,
          savedParams: op === 0x04 ? entryParams : null,
        });
        continue;
      }

      if (op === 0x05) {
        const top = ctrlStack.length > 0 ? ctrlStack[ctrlStack.length - 1] : undefined;
        if (top !== undefined && top.op === 0x04) {
          const elseWork = locals.length * 2 + (top.savedParams !== null ? top.savedParams.length : 0);
          if (!chargeWork(workBudget, elseWork)) {
            return {
              ok: false,
              reason: "hard",
              result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
            };
          }
          top.thenLocals = locals.slice();
          top.thenRel = cloneRelState(relState, localVersions);
          top.thenDead = dead;
          top.thenResults = !dead && top.resultCount > 0 ? peekTopK(top.resultCount, top.stackDepth) : null;
          top.hasElse = true;
          for (let li = 0; li < locals.length; li++) {
            locals[li] = top.savedLocals[li]!;
            localVersions[li] = (localVersions[li] as number) + 1;
          }
          relState = makeRelState();
          dead = top.entryDead;
          vstack.length = top.stackDepth;
          if (top.savedParams !== null) {
            for (let pi = 0; pi < top.savedParams.length; pi++) {
              vstack.push(top.savedParams[pi] as OwnershipVal);
            }
          }
        }
        continue;
      }

      if (op === 0x0b) {
        const frame = ctrlStack.pop();
        if (frame !== undefined) {
          if (!chargeWork(workBudget, locals.length + frame.resultCount)) {
            return {
              ok: false,
              reason: "hard",
              result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
            };
          }
          const fallResults = !dead && frame.resultCount > 0 ? peekTopK(frame.resultCount, frame.stackDepth) : null;
          const merged: {
            locals: OwnershipVal[] | null;
            rel: RelState | null;
            res: OwnershipVal[] | null;
          } = { locals: null, rel: null, res: null };

          const mergePath = (
            pLocals: OwnershipVal[] | null,
            pRel: RelState | null,
            pRes: OwnershipVal[] | null,
          ): void => {
            if (pLocals === null) return;
            if (merged.locals === null) {
              merged.locals = pLocals.slice();
              merged.rel = pRel !== null ? cloneRelState(pRel, localVersions) : makeRelState();
            } else {
              for (let li = 0; li < locals.length; li++) {
                merged.locals[li] = joinVal(merged.locals[li]!, pLocals[li]!);
              }
              if (pRel !== null) {
                merged.rel = merged.rel !== null ? joinRelState(merged.rel, pRel) : cloneRelState(pRel, localVersions);
              }
            }
            if (frame.resultCount > 0) {
              merged.res = joinResultVecs(merged.res, pRes, frame.resultCount);
            }
          };

          if (frame.op === 0x04) {
            if (frame.hasElse) {
              if (!frame.thenDead) mergePath(frame.thenLocals, frame.thenRel, frame.thenResults);
              if (!dead) mergePath(locals, relState, fallResults);
            } else {
              if (!dead) mergePath(locals, relState, fallResults);
              if (!frame.entryDead) {
                mergePath(frame.savedLocals, frame.savedRel, frame.savedParams);
              }
            }
          } else {
            if (!dead) mergePath(locals, relState, fallResults);
          }
          if (frame.exitLocals !== null) {
            mergePath(frame.exitLocals, frame.exitRel, frame.exitResults);
          }

          if (merged.locals !== null) {
            const finalLocals = merged.locals;
            for (let li = 0; li < locals.length; li++) {
              locals[li] = finalLocals[li]!;
              localVersions[li] = (localVersions[li] as number) + 1;
            }
            relState = merged.rel ?? makeRelState();
            dead = false;
          } else {
            dead = true;
            relState = makeRelState();
          }

          vstack.length = frame.stackDepth;
          const finalRes = merged.res;
          for (let ri = 0; ri < frame.resultCount; ri++) {
            vstack.push(finalRes !== null ? (finalRes[ri] ?? TOP_VAL) : TOP_VAL);
          }
        }
        continue;
      }

      // Locals: enforce strict immutability of active `tidParam` and active `base_param`s even in dead code.
      if (op === 0x20 && insn.imm.kind === "u32") {
        vstack.push(getLocalVal(insn.imm.value));
        continue;
      }
      if ((op === 0x21 || op === 0x22) && insn.imm.kind === "u32") {
        const idx = insn.imm.value;
        if (hasTid && idx === spec.tidParam) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} mutates immutable worker tid_param ${String(spec.tidParam)}`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        if (activeBaseParams.has(idx)) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} mutates immutable dynamic region base_param ${String(idx)}`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        const v = popVal(vstack, minD);
        setLocalVal(idx, v);
        if (op === 0x22) vstack.push(getLocalVal(idx));
        continue;
      }

      // Skip value-dependent ownership checks inside dead (unreachable) code after `br`/`return`/`unreachable`.
      if (dead) {
        continue;
      }

      // Bulk memory operations: `memory.copy` (0xfc 0x0a) and `memory.fill` (0xfc 0x0b)
      if (op === 0xfc && (insn.subOpcode === 0x0a || insn.subOpcode === 0x0b)) {
        if (insn.subOpcode === 0x0a) {
          const dstMemIdx = insn.imm.kind === "mem_copy" ? insn.imm.dstMemIdx : 0;
          const srcMemIdx = insn.imm.kind === "mem_copy" ? insn.imm.srcMemIdx : 0;
          if (dstMemIdx !== 0 || srcMemIdx !== 0) {
            return {
              ok: false,
              reason: "hard",
              result: {
                ok: false,
                code: "ownership-violation",
                message: `${insn.mnemonic} accesses memory ${String(dstMemIdx !== 0 ? dstMemIdx : srcMemIdx)}; ownership partition models shared memory 0 only`,
                funcIndex: body.funcIndex,
                offset: insn.offset,
              },
            };
          }
          const lenVal = popVal(vstack, minD);
          const srcVal = popVal(vstack, minD);
          const dstVal = popVal(vstack, minD);
          if (checkMemOps) {
            checkedMemOps += 1;
            if (!chargeWork(workBudget, spec.regions.length * 2)) {
              return {
                ok: false,
                reason: "hard",
                result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
              };
            }
            const dstErr = checkBulkAccessOwnership(dstVal, lenVal, "write", spec, addrLimit, body.funcIndex, insn);
            if (dstErr !== null) {
              return {
                ok: false,
                reason: !dstErr.ok && isUpgradeableViolationMessage(dstErr.message) ? "upgradeable" : "hard",
                result: dstErr,
              };
            }
            const srcErr = checkBulkAccessOwnership(srcVal, lenVal, "read", spec, addrLimit, body.funcIndex, insn);
            if (srcErr !== null) {
              return {
                ok: false,
                reason: !srcErr.ok && isUpgradeableViolationMessage(srcErr.message) ? "upgradeable" : "hard",
                result: srcErr,
              };
            }
          }
          continue;
        }
        // `memory.fill` (0xfc 0x0b): [dst, val, len] -> []
        const memIdx = insn.imm.kind === "mem_zero" ? insn.imm.memIdx : 0;
        if (memIdx !== 0) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} accesses memory ${String(memIdx)}; ownership partition models shared memory 0 only`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        const lenVal = popVal(vstack, minD);
        popVal(vstack, minD); // fill byte value
        const dstVal = popVal(vstack, minD);
        if (checkMemOps) {
          checkedMemOps += 1;
          if (!chargeWork(workBudget, spec.regions.length)) {
            return {
              ok: false,
              reason: "hard",
              result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
            };
          }
          const dstErr = checkBulkAccessOwnership(dstVal, lenVal, "write", spec, addrLimit, body.funcIndex, insn);
          if (dstErr !== null) {
            return {
              ok: false,
              reason: !dstErr.ok && isUpgradeableViolationMessage(dstErr.message) ? "upgradeable" : "hard",
              result: dstErr,
            };
          }
        }
        continue;
      }

      // Direct calls (`0x10 call`, `0x12 return_call`)
      if ((op === 0x10 || op === 0x12) && insn.imm.kind === "u32") {
        const calleeIdx = insn.imm.value;
        const calleeDefIdx = calleeIdx - importedFuncs;
        if (calleeDefIdx < 0 || calleeDefIdx >= mod.functions.length) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} to imported or out-of-range func ${String(calleeIdx)} is disallowed under static race-freedom verification`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        const calleeTypeIdx = mod.functions[calleeDefIdx];
        const calleeFt = calleeTypeIdx !== undefined ? mod.types[calleeTypeIdx] : undefined;
        if (calleeFt === undefined) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} to func ${String(calleeIdx)} has unknown type`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        if (!chargeWork(workBudget, calleeFt.params.length + calleeFt.results.length + 1)) {
          return {
            ok: false,
            reason: "hard",
            result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
          };
        }
        const argVals: OwnershipVal[] = new Array<OwnershipVal>(calleeFt.params.length);
        for (let ai = calleeFt.params.length - 1; ai >= 0; ai--) {
          argVals[ai] = popVal(vstack, minD);
        }
        const callErr = checkCalleeTargets([calleeIdx], argVals, insn, checkMemOps);
        if (callErr !== null) return callErr;
        if (op === 0x12) {
          vstack.length = minD;
          dead = true;
        } else {
          for (let ri = 0; ri < calleeFt.results.length; ri++) {
            vstack.push(calleeFt.results[ri] === "i64" ? TOP_VAL64 : TOP_VAL);
          }
        }
        continue;
      }

      // Indirect calls (`0x11 call_indirect`, `0x13 return_call_indirect`): resolve immutable local funcref tables!
      if (op === 0x11 || op === 0x13) {
        if (insn.imm.kind !== "call_indirect") {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} has invalid immediate`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        const typeIdxImm = insn.imm.typeIndex;
        const tableIdxImm = insn.imm.tableIndex;
        const immTable = tableAnalysis.immutableTables.get(tableIdxImm);
        if (immTable === undefined) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} through table ${String(tableIdxImm)} is disallowed under static race-freedom verification (table is not a provably immutable local funcref table)`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        const sigType = mod.types[typeIdxImm];
        const wantSigId = tableAnalysis.typeSigIds[typeIdxImm];
        if (sigType === undefined || wantSigId === undefined) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} references unknown type index ${String(typeIdxImm)}`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        if (!chargeWork(workBudget, 1 + sigType.params.length + sigType.results.length)) {
          return {
            ok: false,
            reason: "hard",
            result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
          };
        }
        const idxVal = popVal(vstack, minD);
        const argVals: OwnershipVal[] = new Array<OwnershipVal>(sigType.params.length);
        for (let ai = sigType.params.length - 1; ai >= 0; ai--) {
          argVals[ai] = popVal(vstack, minD);
        }

        let candidates: readonly number[];
        if (idxVal.kind === "scalar" && idxVal.abs.kind === "int" && idxVal.abs.lo === idxVal.abs.hi) {
          const s = idxVal.abs.lo;
          if (s < 0 || s >= immTable.slots.length) {
            return {
              ok: false,
              reason: "hard",
              result: {
                ok: false,
                code: "ownership-violation",
                message: `${insn.mnemonic} constant index ${String(s)} is out of bounds for immutable table ${String(tableIdxImm)} (size ${String(immTable.size)})`,
                funcIndex: body.funcIndex,
                offset: insn.offset,
              },
            };
          }
          const targetFn = immTable.slots[s];
          if (targetFn === null || targetFn === undefined) {
            return {
              ok: false,
              reason: "hard",
              result: {
                ok: false,
                code: "ownership-violation",
                message: `${insn.mnemonic} constant slot ${String(s)} in table ${String(tableIdxImm)} is uninitialized`,
                funcIndex: body.funcIndex,
                offset: insn.offset,
              },
            };
          }
          if (immTable.slotSigIds[s] !== wantSigId) {
            return {
              ok: false,
              reason: "hard",
              result: {
                ok: false,
                code: "ownership-violation",
                message: `${insn.mnemonic} constant slot ${String(s)} target func ${String(targetFn)} does not match type ${String(typeIdxImm)}`,
                funcIndex: body.funcIndex,
                offset: insn.offset,
              },
            };
          }
          candidates = [targetFn];
        } else if (
          idxVal.kind === "scalar" &&
          idxVal.abs.kind === "int" &&
          idxVal.abs.lo >= 0 &&
          idxVal.abs.hi < immTable.slots.length
        ) {
          const loS = idxVal.abs.lo;
          const hiS = idxVal.abs.hi;
          if (!chargeWork(workBudget, hiS - loS + 1)) {
            return {
              ok: false,
              reason: "hard",
              result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
            };
          }
          const seen = new Set<number>();
          const rangeTargets: number[] = [];
          for (let s = loS; s <= hiS; s++) {
            const targetFn = immTable.slots[s];
            if (targetFn === null || targetFn === undefined) continue;
            if (immTable.slotSigIds[s] !== wantSigId) continue;
            if (!seen.has(targetFn)) {
              seen.add(targetFn);
              rangeTargets.push(targetFn);
            }
          }
          candidates = rangeTargets;
        } else {
          candidates = immTable.targetsBySigId.get(wantSigId) ?? [];
        }

        if (candidates.length === 0) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} through immutable table ${String(tableIdxImm)} has no matching callee for type ${String(typeIdxImm)}`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            },
          };
        }
        const callErr = checkCalleeTargets(candidates, argVals, insn, checkMemOps);
        if (callErr !== null) return callErr;

        if (op === 0x13) {
          vstack.length = minD;
          dead = true;
        } else {
          for (let ri = 0; ri < sigType.results.length; ri++) {
            vstack.push(sigType.results[ri] === "i64" ? TOP_VAL64 : TOP_VAL);
          }
        }
        continue;
      }

      // Constants
      if (op === 0x41 && insn.imm.kind === "i32") {
        vstack.push(makeScalarVal(makeConst(insn.imm.value >>> 0)));
        continue;
      }
      if (op === 0x42 && insn.imm.kind === "i64") {
        if (insn.imm.hi >= 0 && insn.imm.hi <= SAFE_U64_MAX_HI32) {
          const val = (insn.imm.hi >>> 0) * 4294967296 + (insn.imm.lo >>> 0);
          vstack.push(Number.isSafeInteger(val) ? makeScalarVal(makeConst64(val)) : TOP_VAL64);
        } else {
          vstack.push(TOP_VAL64);
        }
        continue;
      }

      // Condition-refined `select` (0x1b / 0x1c): `[val1, val2, cond] -> [res]`
      if (op === 0x1b || op === 0x1c) {
        const cond = popVal(vstack, minD);
        const val2 = popVal(vstack, minD);
        const val1 = popVal(vstack, minD);
        if (cond.kind === "scalar" && cond.abs.kind === "int") {
          if (cond.abs.lo >= 1) {
            vstack.push(val1);
            continue;
          }
          if (cond.abs.hi === 0) {
            vstack.push(val2);
            continue;
          }
        }
        if (val1.kind === "scalar" && val2.kind === "scalar" && cond.kind === "scalar") {
          const touched: number[] = [];
          if (val1.abs.localIdx >= 0) touched.push(val1.abs.localIdx);
          if (val2.abs.localIdx >= 0 && touched.indexOf(val2.abs.localIdx) < 0) touched.push(val2.abs.localIdx);
          if (cond.abs.cmp !== null) collectCmpTouched(cond.abs.cmp, touched);
          if (cond.abs.compoundCmps !== undefined) {
            for (let ci = 0; ci < cond.abs.compoundCmps.length; ci++) {
              collectCmpTouched(cond.abs.compoundCmps[ci]!, touched);
            }
          }
          for (let ti = 0; ti < touched.length; ti++) {
            const idx = touched[ti] as number;
            const lv = locals[idx]!;
            if (lv.kind === "scalar") {
              const c = cloneAbs(lv.abs);
              c.localIdx = idx;
              c.localVersion = localVersions[idx] as number;
              c.localOffset = 0;
              scratchAbs[idx] = c;
            } else {
              scratchAbs[idx] = localTypes[idx] === "i64" ? makeTop(64) : makeTop(32);
            }
          }
          const selAbs = evalSelectWithCond(val1.abs, val2.abs, cond.abs, scratchAbs, localVersions, -1, addrLimit);
          vstack.push(makeScalarVal(tightenIntAbsByAlign(selAbs)));
        } else {
          vstack.push(joinVal(val1, val2));
        }
        continue;
      }

      // Comparisons: `i32.eqz` (0x45), `i64.eqz` (0x50)
      if (op === 0x45 || op === 0x50) {
        const v = popVal(vstack, minD);
        const w: 32 | 64 = op === 0x50 ? 64 : 32;
        const res = makeInt(0, 1);
        let negPtrCmp: PrivateCmpMeta | null = null;
        if (v.kind === "scalar") {
          const a = v.abs;
          if (a.kind === "int" && a.lo === 0 && a.hi === 0) {
            vstack.push(makeScalarVal(makeConst(1)));
            continue;
          }
          if (a.kind === "int" && a.lo >= 1) {
            vstack.push(makeScalarVal(makeConst(0)));
            continue;
          }
          if (v.ptrCmp !== null) {
            negPtrCmp = { ...v.ptrCmp, op: negateCmpOp(v.ptrCmp.op) };
          }
          const negateOneCmp = (c: CmpMeta): CmpMeta | null => {
            if (c.op >= 0x46 && c.op <= 0x4f) return { ...c, op: negateCmpOp(c.op) };
            if (c.op === 0x45 && c.lhsLocal >= 0) {
              return {
                ...c,
                op: 0x47,
                rhsLocal: -1,
                rhsVersion: -1,
                rhsConst: 0,
                rhsIsLen: false,
                rhsOffset: 0,
                alignGuard: c.alignGuard !== undefined && c.alignGuard !== null ? { ...c.alignGuard, eqZero: !c.alignGuard.eqZero } : null,
              };
            }
            return null;
          };
          const ag: AlignGuardMeta | null =
            a.alignMask !== null && a.alignMask.localVersion === localVersions[a.alignMask.localIdx]
              ? { ...a.alignMask, eqZero: true }
              : null;
          if (a.localIdx >= 0 && a.localOffset === 0 && a.localVersion === localVersions[a.localIdx]) {
            res.cmp = {
              op: 0x45,
              width: w,
              lhsLocal: a.localIdx,
              rhsLocal: -1,
              lhsVersion: a.localVersion,
              rhsVersion: -1,
              lenVersion: -1,
              rhsConst: 0,
              rhsIsLen: false,
              lhsConst: null,
              lhsIsLen: false,
              lhsOffset: 0,
              rhsOffset: 0,
              alignGuard: ag,
            };
          } else if (a.cmp !== null) {
            const neg = negateOneCmp(a.cmp);
            if (neg !== null) res.cmp = neg;
          } else if (a.compoundOp !== undefined && a.compoundCmps !== undefined && a.compoundCmps.length > 0) {
            const negList: CmpMeta[] = [];
            let allOk = true;
            for (let ci = 0; ci < a.compoundCmps.length; ci++) {
              const nc = negateOneCmp(a.compoundCmps[ci]!);
              if (nc === null) {
                allOk = false;
                break;
              }
              negList.push(nc);
            }
            if (allOk && negList.length > 0) {
              res.compoundOp = a.compoundOp === "or" ? "and" : "or";
              res.compoundCmps = negList;
            }
          } else if (ag !== null) {
            res.cmp = {
              op: 0x45,
              width: w,
              lhsLocal: -1,
              rhsLocal: -1,
              lhsVersion: -1,
              rhsVersion: -1,
              lenVersion: -1,
              rhsConst: 0,
              rhsIsLen: false,
              lhsConst: null,
              lhsIsLen: false,
              lhsOffset: 0,
              rhsOffset: 0,
              alignGuard: ag,
            };
          }
        }
        vstack.push(makeScalarVal(res, negPtrCmp));
        continue;
      }

      // Binary integer comparisons: `i32.*` (0x46..0x4f) and `i64.*` (0x51..0x5a)
      if ((op >= 0x46 && op <= 0x4f) || (op >= 0x51 && op <= 0x5a)) {
        const rhsVal = popVal(vstack, minD);
        const lhsVal = popVal(vstack, minD);
        const normOp = op >= 0x51 ? op - 0x0b : op;
        const w: 32 | 64 = op >= 0x51 ? 64 : 32;
        const res = makeInt(0, 1);
        let ptrCmp: PrivateCmpMeta | null = null;

        if (lhsVal.kind === "scalar" && rhsVal.kind === "scalar") {
          const lhs = lhsVal.abs;
          const rhs = rhsVal.abs;
          const lhsFresh = lhs.localIdx >= 0 && lhs.localVersion === localVersions[lhs.localIdx];
          const rhsFresh = rhs.localIdx >= 0 && rhs.localVersion === localVersions[rhs.localIdx];
          const lhsConst = lhs.kind === "int" && lhs.lo === lhs.hi ? lhs.lo : null;
          const rhsConst = rhs.kind === "int" && rhs.lo === rhs.hi ? rhs.lo : null;
          let ag: AlignGuardMeta | null = null;
          if (normOp === 0x46 || normOp === 0x47) {
            if (lhs.alignMask !== null && rhsConst === 0 && lhs.alignMask.localVersion === localVersions[lhs.alignMask.localIdx]) {
              ag = { ...lhs.alignMask, eqZero: normOp === 0x46 };
            } else if (rhs.alignMask !== null && lhsConst === 0 && rhs.alignMask.localVersion === localVersions[rhs.alignMask.localIdx]) {
              ag = { ...rhs.alignMask, eqZero: normOp === 0x46 };
            }
          }
          const lhsSumMeta =
            lhs.sumMeta !== undefined &&
            lhs.sumMeta !== null &&
            localVersions[lhs.sumMeta.aLocal] === lhs.sumMeta.aVer &&
            localVersions[lhs.sumMeta.bLocal] === lhs.sumMeta.bVer
              ? lhs.sumMeta
              : null;
          const rhsSumMeta =
            rhs.sumMeta !== undefined &&
            rhs.sumMeta !== null &&
            localVersions[rhs.sumMeta.aLocal] === rhs.sumMeta.aVer &&
            localVersions[rhs.sumMeta.bLocal] === rhs.sumMeta.bVer
              ? rhs.sumMeta
              : null;
          const lhsSubFromMeta =
            lhs.subFromMeta !== undefined &&
            lhs.subFromMeta !== null &&
            localVersions[lhs.subFromMeta.subLocal] === lhs.subFromMeta.subVer
              ? lhs.subFromMeta
              : null;
          const rhsSubFromMeta =
            rhs.subFromMeta !== undefined &&
            rhs.subFromMeta !== null &&
            localVersions[rhs.subFromMeta.subLocal] === rhs.subFromMeta.subVer
              ? rhs.subFromMeta
              : null;
          res.cmp = {
            op: normOp,
            width: w,
            lhsLocal: lhsFresh ? lhs.localIdx : -1,
            rhsLocal: rhsFresh ? rhs.localIdx : -1,
            lhsVersion: lhsFresh ? lhs.localVersion : -1,
            rhsVersion: rhsFresh ? rhs.localVersion : -1,
            lenVersion: -1,
            rhsConst,
            rhsIsLen: false,
            lhsConst,
            lhsIsLen: false,
            lhsOffset: lhsFresh ? lhs.localOffset : 0,
            rhsOffset: rhsFresh ? rhs.localOffset : 0,
            alignGuard: ag,
            lhsSumMeta,
            rhsSumMeta,
            lhsSubFromMeta,
            rhsSubFromMeta,
          };
        } else if (
          (normOp === 0x46 || normOp === 0x47 || normOp === 0x49 || normOp === 0x4b || normOp === 0x4d || normOp === 0x4f) &&
          lhsVal.kind === "private_addr" &&
          rhsVal.kind === "private_addr" &&
          lhsVal.baseParam === rhsVal.baseParam &&
          lhsVal.stride === rhsVal.stride &&
          isAddrNonWrapping(lhsVal) &&
          isAddrNonWrapping(rhsVal)
        ) {
          const lhsFresh = lhsVal.localIdx >= 0 && lhsVal.localVersion === localVersions[lhsVal.localIdx];
          const rhsFresh = rhsVal.localIdx >= 0 && rhsVal.localVersion === localVersions[rhsVal.localIdx];
          ptrCmp = {
            op: normOp,
            baseKind: "private_addr",
            baseParam: lhsVal.baseParam,
            stride: lhsVal.stride,
            lhsLocal: lhsFresh ? lhsVal.localIdx : -1,
            lhsVersion: lhsFresh ? lhsVal.localVersion : -1,
            lhsOffset: lhsFresh ? lhsVal.localOffset : 0,
            rhsLocal: rhsFresh ? rhsVal.localIdx : -1,
            rhsVersion: rhsFresh ? rhsVal.localVersion : -1,
            rhsOffset: rhsFresh ? rhsVal.localOffset : 0,
            lhsOffMin: lhsVal.base + lhsVal.offMin,
            lhsOffMax: lhsVal.base + lhsVal.offMax,
            rhsOffMin: rhsVal.base + rhsVal.offMin,
            rhsOffMax: rhsVal.base + rhsVal.offMax,
          };
        } else if (
          (normOp === 0x46 || normOp === 0x47 || normOp === 0x49 || normOp === 0x4b || normOp === 0x4d || normOp === 0x4f) &&
          lhsVal.kind === "param_addr" &&
          rhsVal.kind === "param_addr" &&
          lhsVal.param === rhsVal.param &&
          isAddrNonWrapping(lhsVal) &&
          isAddrNonWrapping(rhsVal)
        ) {
          const lhsFresh = lhsVal.localIdx >= 0 && lhsVal.localVersion === localVersions[lhsVal.localIdx];
          const rhsFresh = rhsVal.localIdx >= 0 && rhsVal.localVersion === localVersions[rhsVal.localIdx];
          ptrCmp = {
            op: normOp,
            baseKind: "param_addr",
            baseParam: lhsVal.param,
            stride: 0,
            lhsLocal: lhsFresh ? lhsVal.localIdx : -1,
            lhsVersion: lhsFresh ? lhsVal.localVersion : -1,
            lhsOffset: lhsFresh ? lhsVal.localOffset : 0,
            rhsLocal: rhsFresh ? rhsVal.localIdx : -1,
            rhsVersion: rhsFresh ? rhsVal.localVersion : -1,
            rhsOffset: rhsFresh ? rhsVal.localOffset : 0,
            lhsOffMin: lhsVal.offMin,
            lhsOffMax: lhsVal.offMax,
            rhsOffMin: rhsVal.offMin,
            rhsOffMax: rhsVal.offMax,
          };
        }
        vstack.push(makeScalarVal(res, ptrCmp));
        continue;
      }

      // Unary integer bit-count ops (`clz`/`ctz`/`popcnt`)
      if (op >= 0x67 && op <= 0x69) {
        popVal(vstack, minD);
        vstack.push(makeScalarVal(makeInt(0, 32)));
        continue;
      }
      if (op >= 0x79 && op <= 0x7b) {
        popVal(vstack, minD);
        vstack.push(makeScalarVal(makeInt64(0, 64)));
        continue;
      }

      // Integer arithmetic (`i32.*` 0x6a..0x76, `i64.*` 0x7c..0x88) reusing `src/wasm/transfer.ts` + symbolic `tid * stride`!
      if (op === 0x6c || op === 0x7e) {
        // i32.mul / i64.mul
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        if (a.kind === "tid" && b.kind === "scalar" && b.abs.kind === "int" && b.abs.lo === b.abs.hi && b.abs.lo > 0) {
          vstack.push({ kind: "tid_scaled", scale: b.abs.lo });
        } else if (b.kind === "tid" && a.kind === "scalar" && a.abs.kind === "int" && a.abs.lo === a.abs.hi && a.abs.lo > 0) {
          vstack.push({ kind: "tid_scaled", scale: a.abs.lo });
        } else if (a.kind === "scalar" && b.kind === "scalar") {
          const out = op === 0x6c ? evalI32Mul(a.abs, b.abs) : evalI64Mul(a.abs, b.abs);
          vstack.push(makeScalarVal(out));
        } else {
          vstack.push(op === 0x7e ? TOP_VAL64 : TOP_VAL);
        }
        continue;
      }
      if (op === 0x74 || op === 0x86) {
        // i32.shl / i64.shl
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        if (a.kind === "tid" && b.kind === "scalar" && b.abs.kind === "int" && b.abs.lo === b.abs.hi && b.abs.lo >= 0 && b.abs.lo <= 30) {
          vstack.push({ kind: "tid_scaled", scale: 2 ** b.abs.lo });
        } else if (a.kind === "scalar" && b.kind === "scalar") {
          const out = op === 0x74 ? evalI32Shl(a.abs, b.abs) : evalI64Shl(a.abs, b.abs);
          vstack.push(makeScalarVal(out));
        } else {
          vstack.push(op === 0x86 ? TOP_VAL64 : TOP_VAL);
        }
        continue;
      }
      if (op === 0x6a || op === 0x7c) {
        // i32.add / i64.add
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        if (a.kind === "scalar" && b.kind === "scalar") {
          const out =
            op === 0x6a
              ? evalI32Add(a.abs, b.abs, addrLimit, relState, localVersions)
              : evalI64Add(a.abs, b.abs, addrLimit, localVersions);
          vstack.push(makeScalarVal(out));
        } else if (a.kind === "param_addr" && b.kind === "scalar" && b.abs.kind === "int") {
          const newMax = a.offMax + b.abs.hi;
          if (checkParamAddWrapSafe(a.param, newMax)) {
            const newAlign = minAlign(a.offAlign, b.abs.alignMod);
            const carryLocal =
              b.abs.lo === b.abs.hi && a.localIdx >= 0 && a.localOffset >= 0 && a.localOffset + b.abs.lo <= 4096;
            vstack.push(
              makeParamAddr(
                a.param,
                a.offMin + b.abs.lo,
                newMax,
                newAlign,
                carryLocal ? a.localIdx : -1,
                carryLocal ? a.localVersion : -1,
                carryLocal ? a.localOffset + b.abs.lo : 0,
              ),
            );
          } else {
            vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
          }
        } else if (b.kind === "param_addr" && a.kind === "scalar" && a.abs.kind === "int") {
          const newMax = b.offMax + a.abs.hi;
          if (checkParamAddWrapSafe(b.param, newMax)) {
            const newAlign = minAlign(b.offAlign, a.abs.alignMod);
            const carryLocal =
              a.abs.lo === a.abs.hi && b.localIdx >= 0 && b.localOffset >= 0 && b.localOffset + a.abs.lo <= 4096;
            vstack.push(
              makeParamAddr(
                b.param,
                b.offMin + a.abs.lo,
                newMax,
                newAlign,
                carryLocal ? b.localIdx : -1,
                carryLocal ? b.localVersion : -1,
                carryLocal ? b.localOffset + a.abs.lo : 0,
              ),
            );
          } else {
            vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
          }
        } else if (a.kind === "param_addr" && b.kind === "tid_scaled") {
          if (checkPrivateAddWrapSafe(a.param, b.scale, a.offMax)) {
            vstack.push(makePrivateAddr(a.param, a.offMin, b.scale, 0, a.offMax - a.offMin, a.offAlign));
          } else {
            vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
          }
        } else if (b.kind === "param_addr" && a.kind === "tid_scaled") {
          if (checkPrivateAddWrapSafe(b.param, a.scale, b.offMax)) {
            vstack.push(makePrivateAddr(b.param, b.offMin, a.scale, 0, b.offMax - b.offMin, b.offAlign));
          } else {
            vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
          }
        } else if (a.kind === "tid_scaled" && b.kind === "scalar" && b.abs.kind === "int") {
          if (checkPrivateAddWrapSafe(undefined, a.scale, b.abs.hi)) {
            vstack.push(
              makePrivateAddr(undefined, b.abs.lo, a.scale, 0, b.abs.hi - b.abs.lo, b.abs.lo === b.abs.hi ? gcd16(b.abs.lo) : b.abs.alignMod),
            );
          } else {
            vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
          }
        } else if (b.kind === "tid_scaled" && a.kind === "scalar" && a.abs.kind === "int") {
          if (checkPrivateAddWrapSafe(undefined, b.scale, a.abs.hi)) {
            vstack.push(
              makePrivateAddr(undefined, a.abs.lo, b.scale, 0, a.abs.hi - a.abs.lo, a.abs.lo === a.abs.hi ? gcd16(a.abs.lo) : a.abs.alignMod),
            );
          } else {
            vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
          }
        } else if (a.kind === "private_addr" && b.kind === "scalar" && b.abs.kind === "int") {
          const newOffMax = a.offMax + b.abs.hi;
          const newTotMax = a.base + newOffMax;
          if (checkPrivateAddWrapSafe(a.baseParam, a.stride, newTotMax)) {
            const bAlign = b.abs.lo === b.abs.hi ? gcd16(b.abs.lo) : b.abs.alignMod;
            const newAlign = minAlign(a.offAlign, bAlign);
            const carryLocal =
              b.abs.lo === b.abs.hi && a.localIdx >= 0 && a.localOffset >= 0 && a.localOffset + b.abs.lo <= 4096;
            vstack.push(
              makePrivateAddr(
                a.baseParam,
                a.base,
                a.stride,
                a.offMin + b.abs.lo,
                newOffMax,
                newAlign,
                carryLocal ? a.localIdx : -1,
                carryLocal ? a.localVersion : -1,
                carryLocal ? a.localOffset + b.abs.lo : 0,
              ),
            );
          } else {
            vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
          }
        } else if (b.kind === "private_addr" && a.kind === "scalar" && a.abs.kind === "int") {
          const newOffMax = b.offMax + a.abs.hi;
          const newTotMax = b.base + newOffMax;
          if (checkPrivateAddWrapSafe(b.baseParam, b.stride, newTotMax)) {
            const aAlign = a.abs.lo === a.abs.hi ? gcd16(a.abs.lo) : a.abs.alignMod;
            const newAlign = minAlign(b.offAlign, aAlign);
            const carryLocal =
              a.abs.lo === a.abs.hi && b.localIdx >= 0 && b.localOffset >= 0 && b.localOffset + a.abs.lo <= 4096;
            vstack.push(
              makePrivateAddr(
                b.baseParam,
                b.base,
                b.stride,
                b.offMin + a.abs.lo,
                newOffMax,
                newAlign,
                carryLocal ? b.localIdx : -1,
                carryLocal ? b.localVersion : -1,
                carryLocal ? b.localOffset + a.abs.lo : 0,
              ),
            );
          } else {
            vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
          }
        } else {
          vstack.push(op === 0x7c ? TOP_VAL64 : TOP_VAL);
        }
        continue;
      }
      if (op === 0x6b || op === 0x7d) {
        // i32.sub / i64.sub
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        if (a.kind === "scalar" && b.kind === "scalar") {
          const out =
            op === 0x6b
              ? evalI32Sub(a.abs, b.abs, relState, localVersions)
              : evalI64Sub(a.abs, b.abs, localVersions);
          vstack.push(makeScalarVal(out));
        } else if (a.kind === "private_addr" && b.kind === "scalar" && b.abs.kind === "int") {
          const totMin = a.base + a.offMin;
          const totMax = a.base + a.offMax;
          if (totMin >= b.abs.hi) {
            const newTotMin = totMin - b.abs.hi;
            const newTotMax = totMax - b.abs.lo;
            const bAlign = b.abs.lo === b.abs.hi ? gcd16(b.abs.lo) : b.abs.alignMod;
            const newBase = Math.min(a.base, newTotMin);
            vstack.push(
              makePrivateAddr(
                a.baseParam,
                newBase,
                a.stride,
                newTotMin - newBase,
                newTotMax - newBase,
                minAlign(a.offAlign, bAlign),
              ),
            );
          } else {
            vstack.push(op === 0x7d ? TOP_VAL64 : TOP_VAL);
          }
        } else if (
          a.kind === "private_addr" &&
          b.kind === "private_addr" &&
          a.baseParam === b.baseParam &&
          a.stride === b.stride &&
          isAddrNonWrapping(a) &&
          isAddrNonWrapping(b) &&
          a.base + a.offMin >= b.base + b.offMax
        ) {
          const lo = a.base + a.offMin - (b.base + b.offMax);
          const hi = a.base + a.offMax - (b.base + b.offMin);
          vstack.push(makeScalarVal(makeIntW(op === 0x7d ? 64 : 32, lo, hi, null, -1, 0, -1, minAlign(a.offAlign, b.offAlign))));
        } else if (a.kind === "param_addr" && b.kind === "scalar" && b.abs.kind === "int" && a.offMin >= b.abs.hi) {
          const bAlign = b.abs.lo === b.abs.hi ? gcd16(b.abs.lo) : b.abs.alignMod;
          vstack.push(makeParamAddr(a.param, a.offMin - b.abs.hi, a.offMax - b.abs.lo, minAlign(a.offAlign, bAlign)));
        } else if (
          a.kind === "param_addr" &&
          b.kind === "param_addr" &&
          a.param === b.param &&
          isAddrNonWrapping(a) &&
          isAddrNonWrapping(b) &&
          a.offMin >= b.offMax
        ) {
          vstack.push(makeScalarVal(makeIntW(op === 0x7d ? 64 : 32, a.offMin - b.offMax, a.offMax - b.offMin, null, -1, 0, -1, minAlign(a.offAlign, b.offAlign))));
        } else {
          vstack.push(op === 0x7d ? TOP_VAL64 : TOP_VAL);
        }
        continue;
      }
      if (op === 0x71 || op === 0x72 || op === 0x83 || op === 0x84) {
        // i32.and / i32.or / i64.and / i64.or (preserving compound condition terms for `i32.and`/`i32.or`!)
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        const w64 = op === 0x83 || op === 0x84;
        const aAbs = a.kind === "scalar" ? a.abs : makeTop(w64 ? 64 : 32);
        const bAbs = b.kind === "scalar" ? b.abs : makeTop(w64 ? 64 : 32);
        const out =
          op === 0x71
            ? evalI32And(aAbs, bAbs)
            : op === 0x72
              ? evalI32Or(aAbs, bAbs)
              : op === 0x83
                ? evalI64And(aAbs, bAbs)
                : evalI64Or(aAbs, bAbs);
        if ((op === 0x71 || op === 0x72) && a.kind === "scalar" && b.kind === "scalar") {
          const wantOp: "and" | "or" = op === 0x71 ? "and" : "or";
          const terms: CmpMeta[] = [];
          const collectTerms = (side: AbsVal): boolean => {
            if (side.cmp !== null && cmpStillFresh(side.cmp, localVersions, -1)) {
              terms.push(side.cmp);
              return true;
            }
            if (side.compoundOp === wantOp && side.compoundCmps !== undefined && side.compoundCmps.length > 0) {
              let added = false;
              for (let ci = 0; ci < side.compoundCmps.length; ci++) {
                const c = side.compoundCmps[ci]!;
                if (cmpStillFresh(c, localVersions, -1)) {
                  terms.push(c);
                  added = true;
                }
              }
              return added;
            }
            return false;
          };
          const lHas = collectTerms(aAbs);
          const rHas = collectTerms(bAbs);
          if (lHas && rHas && terms.length <= MAX_COMPOUND_CMPS) {
            out.compoundOp = wantOp;
            out.compoundCmps = terms;
          }
        }
        vstack.push(makeScalarVal(out));
        continue;
      }
      if (
        op === 0x6d || op === 0x6e || op === 0x6f || op === 0x70 ||
        op === 0x73 || op === 0x75 || op === 0x76 ||
        op === 0x7f || op === 0x80 || op === 0x81 || op === 0x82 ||
        op === 0x85 || op === 0x87 || op === 0x88
      ) {
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        const w64 = op >= 0x7f;
        const aAbs = a.kind === "scalar" ? a.abs : makeTop(w64 ? 64 : 32);
        const bAbs = b.kind === "scalar" ? b.abs : makeTop(w64 ? 64 : 32);
        let out: AbsVal;
        if (op === 0x6d) out = evalI32DivS(aAbs, bAbs);
        else if (op === 0x6e) out = evalI32DivU(aAbs, bAbs);
        else if (op === 0x6f) out = evalI32RemS(aAbs, bAbs);
        else if (op === 0x70) out = evalI32RemU(aAbs, bAbs);
        else if (op === 0x73) out = evalI32Xor(aAbs, bAbs);
        else if (op === 0x75) out = evalI32ShrS(aAbs, bAbs);
        else if (op === 0x76) out = evalI32ShrU(aAbs, bAbs);
        else if (op === 0x7f) out = evalI64DivS(aAbs, bAbs);
        else if (op === 0x80) out = evalI64DivU(aAbs, bAbs);
        else if (op === 0x81) out = evalI64RemS(aAbs, bAbs);
        else if (op === 0x82) out = evalI64RemU(aAbs, bAbs);
        else if (op === 0x85) out = evalI64Xor(aAbs, bAbs);
        else if (op === 0x87) out = evalI64ShrS(aAbs, bAbs);
        else out = evalI64ShrU(aAbs, bAbs);
        vstack.push(makeScalarVal(out));
        continue;
      }

      // Integer conversions & sign-extensions (`0xa7`, `0xac`, `0xad`, `0xc0..0xc4`)
      if (op === 0xa7 || op === 0xac || op === 0xad || (op >= 0xc0 && op <= 0xc4)) {
        const v = popVal(vstack, minD);
        if (v.kind === "scalar") {
          let out: AbsVal;
          if (op === 0xa7) out = evalI32WrapI64(v.abs);
          else if (op === 0xad) out = evalI64ExtendI32U(v.abs);
          else if (op === 0xac) out = evalI64ExtendI32S(v.abs);
          else if (op === 0xc0) out = evalI32ExtendS(v.abs, 8);
          else if (op === 0xc1) out = evalI32ExtendS(v.abs, 16);
          else if (op === 0xc2) out = evalI64ExtendS(v.abs, 8);
          else if (op === 0xc3) out = evalI64ExtendS(v.abs, 16);
          else out = evalI64ExtendS(v.abs, 32);
          vstack.push(makeScalarVal(out));
        } else {
          vstack.push(op === 0xa7 || op === 0xc0 || op === 0xc1 ? TOP_VAL : TOP_VAL64);
        }
        continue;
      }

      // Memory operations (scalar, SIMD, atomic): classify and enforce ownership strictly!
      const memCls = classifyWasmMemOp(insn);
      if (memCls !== null) {
        let memOff = 0;
        let memOffHi = 0;
        let memIdx = 0;
        if (insn.imm.kind === "memarg" || insn.imm.kind === "memarg_lane") {
          memOff = insn.imm.offset;
          memOffHi = insn.imm.offsetHi;
          memIdx = insn.imm.memIdx;
        }
        if (memIdx !== 0) {
          return {
            ok: false,
            reason: "hard",
            result: {
              ok: false,
              code: "ownership-violation",
              funcIndex: body.funcIndex,
              offset: insn.offset,
              message: `${insn.mnemonic} accesses memory ${String(memIdx)}; ownership partition models shared memory 0 only`,
            },
          };
        }
        let addrVal: OwnershipVal;
        if (op === 0xfe && insn.subOpcode !== null && insn.subOpcode >= 0x48 && insn.subOpcode <= 0x4e) {
          popVal(vstack, minD);
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else if (op === 0xfe && (insn.subOpcode === 0x01 || insn.subOpcode === 0x02)) {
          popVal(vstack, minD);
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else if (op === 0xfe && insn.subOpcode === 0x00) {
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else if (op === 0xfd && insn.subOpcode !== null && insn.subOpcode >= 0x54 && insn.subOpcode <= 0x5b) {
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else if (memCls.isWrite) {
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else {
          addrVal = popVal(vstack, minD);
        }

        if (checkMemOps) {
          checkedMemOps += 1;
          if (!chargeWork(workBudget, spec.regions.length)) {
            return {
              ok: false,
              reason: "hard",
              result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
            };
          }
          const violation = checkMemAccessOwnership(
            addrVal,
            memOff,
            memOffHi,
            memCls,
            spec,
            addrLimit,
            body.funcIndex,
            insn,
            isMemory64,
          );
          if (violation !== null) {
            return {
              ok: false,
              reason: !violation.ok && isUpgradeableViolationMessage(violation.message) ? "upgradeable" : "hard",
              result: violation,
            };
          }
        }

        const producesResult =
          !memCls.isWrite ||
          (op === 0xfe && insn.subOpcode !== null && (insn.subOpcode <= 0x02 || insn.subOpcode >= 0x1e));
        if (producesResult) {
          const isI64Load =
            op === 0x29 ||
            (op >= 0x30 && op <= 0x35) ||
            (op === 0xfe && insn.subOpcode !== null && (insn.subOpcode === 0x11 || insn.subOpcode === 0x14 || insn.subOpcode === 0x15 || insn.subOpcode === 0x16 || (insn.subOpcode >= 0x1e && insn.subOpcode <= 0x4e && ((insn.subOpcode - 0x1e) % 7 === 1 || (insn.subOpcode - 0x1e) % 7 >= 4))));
          const isLoadU8 = op === 0x2d || op === 0x31 || (op === 0xfe && (insn.subOpcode === 0x12 || insn.subOpcode === 0x14));
          const isLoadU16 = op === 0x2f || op === 0x33 || (op === 0xfe && (insn.subOpcode === 0x13 || insn.subOpcode === 0x15));
          if (isLoadU8) {
            vstack.push(makeScalarVal(isI64Load ? makeInt64(0, 255) : makeInt(0, 255)));
          } else if (isLoadU16) {
            vstack.push(makeScalarVal(isI64Load ? makeInt64(0, 65535) : makeInt(0, 65535)));
          } else {
            vstack.push(isI64Load ? TOP_VAL64 : TOP_VAL);
          }
        }
        continue;
      }

      // Drop / nop / fence / branches / return / unreachable
      if (op === 0x1a) {
        popVal(vstack, minD);
        continue;
      }
      if (op === 0x01 || (op === 0xfe && insn.subOpcode === 0x03)) {
        continue;
      }
      if (op === 0x0d) {
        // br_if: taken edge refines with truth=true, fallthrough refines with truth=false!
        const cond = popVal(vstack, minD);
        if (insn.imm.kind === "u32") {
          const takenLocals = locals.slice();
          const takenRel = cloneRelState(relState, localVersions);
          applyCondRefinement(takenLocals, takenRel, cond, true, localVersions);
          if (!mergeBranchToLabel(insn.imm.value, takenLocals, takenRel, minD, minRecordFrameIdx)) {
            return {
              ok: false,
              reason: "hard",
              result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
            };
          }
          applyCondRefinement(locals, relState, cond, false, localVersions);
        }
        continue;
      }
      if (op === 0x0c) {
        if (insn.imm.kind === "u32" && !mergeBranchToLabel(insn.imm.value, locals, relState, minD, minRecordFrameIdx)) {
          return {
            ok: false,
            reason: "hard",
            result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
          };
        }
        vstack.length = minD;
        dead = true;
        continue;
      }
      if (op === 0x0e) {
        popVal(vstack, minD);
        if (insn.imm.kind === "br_table") {
          if (!chargeWork(workBudget, insn.imm.targets.length + 1)) {
            return {
              ok: false,
              reason: "hard",
              result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
            };
          }
          const seenDepths = new Set<number>();
          for (let ti = 0; ti < insn.imm.targets.length; ti++) {
            const depth = insn.imm.targets[ti] as number;
            if (seenDepths.has(depth)) continue;
            seenDepths.add(depth);
            if (!mergeBranchToLabel(depth, locals, relState, minD, minRecordFrameIdx)) {
              return {
                ok: false,
                reason: "hard",
                result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
              };
            }
          }
          if (
            !seenDepths.has(insn.imm.defaultTarget) &&
            !mergeBranchToLabel(insn.imm.defaultTarget, locals, relState, minD, minRecordFrameIdx)
          ) {
            return {
              ok: false,
              reason: "hard",
              result: makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset),
            };
          }
        }
        vstack.length = minD;
        dead = true;
        continue;
      }
      if (op === 0x0f || op === 0x00) {
        vstack.length = minD;
        dead = true;
        continue;
      }

      // SIMD i32-range-producing ops (`bitmask`, `any_true`, `all_true`, `extract_lane_u`) from `transfer.ts`
      if (op === 0xfd && insn.subOpcode !== null) {
        const simdRange = evalSimdI32Range(insn.subOpcode);
        if (simdRange.kind === "int") {
          popVal(vstack, minD);
          vstack.push(makeScalarVal(simdRange));
          continue;
        }
      }

      // Exact stack arity for all other core & prefixed Wasm ops (never wipe `vstack` on modeled ops!)
      const opArity = wasmCoreOpStackArity(op, insn.subOpcode);
      if (opArity !== null) {
        for (let p = 0; p < opArity.pops; p++) popVal(vstack, minD);
        for (let p = 0; p < opArity.pushes; p++) {
          vstack.push(addrWidth === 64 && (op === 0x3f || (op >= 0x79 && op <= 0x8a)) ? TOP_VAL64 : TOP_VAL);
        }
        continue;
      }

      // Truly unrecognized opcode: fail-safe conservative wipe of current frame to TOP
      vstack.length = minD;
    }
    return null;
  };

  const err = runRange(0, body.insns.length - 1, true, 0);
  if (err !== null) return err;
  return { ok: true, checkedMemOps };
}

/**
 * Verifies module-wide static data-race freedom for a WebAssembly threads module under an
 * explicit `WasmOwnershipSpec` partition.
 */
export function verifyWasmThreadsOwnership(
  mod: WasmDecodedModule,
  spec: WasmOwnershipSpec,
  profile: WasmProfile,
  options?: VerifyWasmOwnershipOptions,
): WasmOwnershipResult {
  if (profile.threads !== true) {
    return {
      ok: false,
      code: "invalid-ownership-spec",
      message: "--check-race-freedom requires a WebAssembly threads target/profile (wasm32-*-threads or wasm64-*-threads)",
      funcIndex: null,
      offset: null,
    };
  }
  if (spec.maxThreads < 1 || spec.maxThreads > MAX_THREADS_BOUND) {
    return {
      ok: false,
      code: "invalid-ownership-spec",
      message: `max_threads must be in [1, ${String(MAX_THREADS_BOUND)}]`,
      funcIndex: null,
      offset: null,
    };
  }
  if (spec.regions.length === 0 || spec.regions.length > MAX_OWNERSHIP_REGIONS) {
    return {
      ok: false,
      code: "invalid-ownership-spec",
      message: `regions must contain between 1 and ${String(MAX_OWNERSHIP_REGIONS)} entries`,
      funcIndex: null,
      offset: null,
    };
  }

  const configuredWorkLimit =
    options?.maxWorkUnits !== undefined
      ? Number.isFinite(options.maxWorkUnits) && options.maxWorkUnits > 0
        ? Math.floor(options.maxWorkUnits)
        : 0
      : DEFAULT_OWNERSHIP_WORK_BUDGET;
  const workBudget: OwnershipWorkBudget = options?.workBudget ?? { remaining: configuredWorkLimit };
  if (!Number.isFinite(workBudget.remaining) || workBudget.remaining < 0) {
    return makeWorkBudgetExceeded(0, null, null);
  }
  const reportedWorkLimit =
    options?.workBudget !== undefined ? Math.floor(workBudget.remaining) : configuredWorkLimit;

  // Charge module import and memory scans before walking them.
  if (!chargeWork(workBudget, 1 + mod.imports.length * 2 + mod.memories.length)) {
    return makeWorkBudgetExceeded(reportedWorkLimit, null, null);
  }

  // Zero unmodeled imported callbacks allowed.
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind === "func") {
      return {
        ok: false,
        code: "ownership-violation",
        message: `imported function "${imp.module}.${imp.name}" is disallowed under static race-freedom verification (unmodeled host callback)`,
        funcIndex: null,
        offset: null,
      };
    }
  }

  // Determine bounded linear-memory ceiling (must have exactly one shared memory with bounded max).
  let memCount = 0;
  let memPages = 0;
  let hasSharedMem = false;
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind === "memory") {
      memCount += 1;
      const impLim = imp.desc.memoryType.limits;
      if (memCount === 1 && impLim.shared === true && impLim.max !== null) {
        const p64 = safeU64Pages(impLim.max, impLim.maxHi ?? 0);
        if (p64 !== null) {
          hasSharedMem = true;
          memPages = p64;
        }
      }
    }
  }
  for (let i = 0; i < mod.memories.length; i++) {
    const m = mod.memories[i]!;
    memCount += 1;
    if (memCount === 1 && m.limits.shared === true && m.limits.max !== null) {
      const p64 = safeU64Pages(m.limits.max, m.limits.maxHi ?? 0);
      if (p64 !== null) {
        hasSharedMem = true;
        memPages = p64;
      }
    }
  }
  if (memCount !== 1 || !hasSharedMem || memPages <= 0) {
    return {
      ok: false,
      code: "invalid-ownership-spec",
      message: "static race-freedom verification requires a declared shared linear memory with bounded maximum pages",
      funcIndex: null,
      offset: null,
    };
  }
  const memBytes = memPages * 65536;
  const addrLimit = profile.memory.addressType === "i64" ? memBytes : Math.min(memBytes, U32_LIMIT);

  // Validate region bounds and pairwise disjointness.
  const regionPairsWork = spec.regions.length + ((spec.regions.length * (spec.regions.length - 1)) >> 1);
  if (!chargeWork(workBudget, regionPairsWork)) {
    return makeWorkBudgetExceeded(reportedWorkLimit, null, null);
  }
  const dynamicBaseParamSet = new Set<number>();
  for (let i = 0; i < spec.regions.length; i++) {
    const a = spec.regions[i]!;
    if (a.baseParam !== undefined) {
      if (!Number.isSafeInteger(a.baseParam) || a.baseParam < 0 || a.baseParam > 63 || a.baseParam === spec.tidParam) {
        return {
          ok: false,
          code: "invalid-ownership-spec",
          message: `ownership region "${a.name}" has invalid base_param ${String(a.baseParam)}`,
          funcIndex: null,
          offset: null,
        };
      }
      dynamicBaseParamSet.add(a.baseParam);
    }
    if (a.base < 0 || a.size <= 0 || a.base + a.size > addrLimit) {
      return {
        ok: false,
        code: "invalid-ownership-spec",
        message: `ownership region "${a.name}" [${String(a.base)}, ${String(a.base + a.size)}) exceeds memory bound ${String(addrLimit)}`,
        funcIndex: null,
        offset: null,
      };
    }
    if (a.kind === "thread_private") {
      if (a.stride === undefined || a.stride <= 0 || spec.maxThreads * a.stride > a.size) {
        return {
          ok: false,
          code: "invalid-ownership-spec",
          message: `thread_private region "${a.name}" requires positive stride with max_threads * stride <= size`,
          funcIndex: null,
          offset: null,
        };
      }
    }
    for (let j = i + 1; j < spec.regions.length; j++) {
      const b = spec.regions[j]!;
      // Static regions and regions sharing the same base_param must be statically pairwise disjoint.
      if (a.baseParam === b.baseParam && a.base < b.base + b.size && b.base < a.base + a.size) {
        return {
          ok: false,
          code: "invalid-ownership-spec",
          message: `ownership regions "${a.name}" and "${b.name}" overlap`,
          funcIndex: null,
          offset: null,
        };
      }
    }
  }
  const dynamicBaseParams: number[] = [];
  for (const bp of dynamicBaseParamSet) dynamicBaseParams.push(bp);
  dynamicBaseParams.sort((x, y) => x - y);

  const importedFuncs = countImportedFuncs(mod);
  const tableAnalysis = analyzeOwnershipTables(mod, importedFuncs, workBudget);
  if (tableAnalysis === null) {
    return makeWorkBudgetExceeded(reportedWorkLimit, null, null);
  }
  if (options?.extraRootFuncIndices !== undefined) {
    if (!chargeWork(workBudget, options.extraRootFuncIndices.length)) {
      return makeWorkBudgetExceeded(reportedWorkLimit, null, null);
    }
    for (let i = 0; i < options.extraRootFuncIndices.length; i++) {
      const fnIdx = options.extraRootFuncIndices[i] as number;
      const ci = fnIdx - importedFuncs;
      if (!Number.isInteger(fnIdx) || ci < 0 || ci >= mod.codes.length) {
        return {
          ok: false,
          code: "ownership-violation",
          message: `selected function index ${String(fnIdx)} has no defined code body for ownership verification`,
          funcIndex: fnIdx,
          offset: null,
        };
      }
    }
  }
  const targetCodeIndices: readonly number[] | null =
    options?.codeIndices !== undefined
      ? options.codeIndices
      : computeReachableCodeIndices(mod, importedFuncs, workBudget, options?.extraRootFuncIndices);
  if (targetCodeIndices === null) {
    return makeWorkBudgetExceeded(reportedWorkLimit, null, null);
  }

  const analyzedCodeSet = new Set<number>();
  for (let i = 0; i < targetCodeIndices.length; i++) {
    analyzedCodeSet.add(targetCodeIndices[i] as number);
  }

  // Identify externally invocable root functions (exports, start, extra roots, global ref.func, non-immutable/exported table entries).
  const rootCodeSet = new Set<number>();
  const addRoot = (funcIdx: number): void => {
    const ci = funcIdx - importedFuncs;
    if (ci >= 0 && ci < mod.codes.length && analyzedCodeSet.has(ci)) rootCodeSet.add(ci);
  };
  if (options?.extraRootFuncIndices !== undefined) {
    for (let i = 0; i < options.extraRootFuncIndices.length; i++) addRoot(options.extraRootFuncIndices[i] as number);
  }
  if (mod.start !== null) addRoot(mod.start);
  for (let i = 0; i < mod.exports.length; i++) {
    const ex = mod.exports[i]!;
    if (ex.kind === "func") addRoot(ex.index);
  }
  for (const ci of tableAnalysis.hostCallableElementFuncs) {
    if (analyzedCodeSet.has(ci)) rootCodeSet.add(ci);
  }
  for (let i = 0; i < mod.globals.length; i++) {
    const gInit = mod.globals[i]!.init;
    for (let j = 0; j < gInit.length; j++) {
      const ins = gInit[j] as WasmInsn;
      if (ins.opcode === 0xd2 && ins.imm.kind === "u32") addRoot(ins.imm.value);
    }
  }
  if (rootCodeSet.size === 0) {
    for (let i = 0; i < targetCodeIndices.length; i++) {
      rootCodeSet.add(targetCodeIndices[i] as number);
    }
  }

  let totalCheckedInsns = 0;
  const maxTotalInsns =
    options?.maxTotalInstructions !== undefined && options.maxTotalInstructions > 0
      ? options.maxTotalInstructions
      : MAX_OWNERSHIP_TOTAL_INSNS;
  const isMemory64 = profile.memory.addressType === "i64";
  const expectedAddrType: WasmValType = profile.memory.addressType;
  const hasAnyThreadPrivate = spec.regions.some((r) => r.kind === "thread_private");

  const cfgByCode = new Map<number, FuncCfgInfo>();
  const canTakeTid = new Map<number, boolean>();
  const canTakeBase = new Map<number, Set<number>>();
  const callAdj = new Map<number, number[]>();

  for (let ti = 0; ti < targetCodeIndices.length; ti++) {
    const ci = targetCodeIndices[ti] as number;
    const body = mod.codes[ci];
    if (body === undefined) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `missing code body at defined index ${String(ci)}`,
        funcIndex: importedFuncs + ci,
        offset: null,
      };
    }
    if (!chargeWork(workBudget, 1 + dynamicBaseParams.length)) {
      return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, body.bodyOffset);
    }
    if (body.insns.length > MAX_OWNERSHIP_FUNC_INSNS) {
      return {
        ok: false,
        code: "ownership-budget-exceeded",
        message: `function ${String(body.funcIndex)} has ${String(body.insns.length)} instructions, exceeding per-function ownership budget (${String(MAX_OWNERSHIP_FUNC_INSNS)})`,
        funcIndex: body.funcIndex,
        offset: body.bodyOffset,
      };
    }
    totalCheckedInsns += body.insns.length;
    if (totalCheckedInsns > maxTotalInsns) {
      return {
        ok: false,
        code: "ownership-budget-exceeded",
        message: `static race-freedom verification exceeded total instruction budget (${String(maxTotalInsns)})`,
        funcIndex: body.funcIndex,
        offset: body.bodyOffset,
      };
    }
    const typeIdx = mod.functions[ci];
    const ft = typeIdx !== undefined ? mod.types[typeIdx] : undefined;
    if (ft === undefined) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `missing function type for code body ${String(body.funcIndex)}`,
        funcIndex: body.funcIndex,
        offset: body.bodyOffset,
      };
    }
    canTakeTid.set(ci, spec.tidParam < ft.params.length && ft.params[spec.tidParam] === expectedAddrType);
    const matchingBase = new Set<number>();
    for (let bi = 0; bi < dynamicBaseParams.length; bi++) {
      const bp = dynamicBaseParams[bi] as number;
      if (bp < ft.params.length && ft.params[bp] === expectedAddrType) {
        matchingBase.add(bp);
      }
    }
    canTakeBase.set(ci, matchingBase);

    const cfg = analyzeFuncCfg(body.insns, spec, workBudget);
    if (cfg === null) {
      return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, body.bodyOffset);
    }
    cfgByCode.set(ci, cfg);

    // Collect direct + immutable-table indirect callee edges for callees-first ordering.
    const callees: number[] = [];
    const seenCallee = new Set<number>();
    for (let ii = 0; ii < body.insns.length; ii++) {
      const ins = body.insns[ii] as WasmInsn;
      if ((ins.opcode === 0x10 || ins.opcode === 0x12) && ins.imm.kind === "u32") {
        const calleeCi = ins.imm.value - importedFuncs;
        if (analyzedCodeSet.has(calleeCi) && !seenCallee.has(calleeCi)) {
          seenCallee.add(calleeCi);
          callees.push(calleeCi);
        }
      } else if ((ins.opcode === 0x11 || ins.opcode === 0x13) && ins.imm.kind === "call_indirect") {
        const immTable = tableAnalysis.immutableTables.get(ins.imm.tableIndex);
        const sigId = tableAnalysis.typeSigIds[ins.imm.typeIndex];
        if (immTable !== undefined && sigId !== undefined) {
          const targets = immTable.targetsBySigId.get(sigId);
          if (targets !== undefined) {
            for (let k = 0; k < targets.length; k++) {
              const calleeCi = (targets[k] as number) - importedFuncs;
              if (analyzedCodeSet.has(calleeCi) && !seenCallee.has(calleeCi)) {
                seenCallee.add(calleeCi);
                callees.push(calleeCi);
              }
            }
          }
        }
      }
    }
    callAdj.set(ci, callees);
  }

  // Build deterministic callees-first post-order over `targetCodeIndices`.
  const evalOrder: number[] = [];
  const visitState = new Map<number, number>(); // 1 = visiting, 2 = done
  for (let i = 0; i < targetCodeIndices.length; i++) {
    const startCi = targetCodeIndices[i] as number;
    if (visitState.get(startCi) === 2) continue;
    const dfsStack: { ci: number; edgeIdx: number }[] = [{ ci: startCi, edgeIdx: 0 }];
    visitState.set(startCi, 1);
    while (dfsStack.length > 0) {
      const top = dfsStack[dfsStack.length - 1]!;
      const edges = callAdj.get(top.ci) ?? [];
      if (top.edgeIdx < edges.length) {
        const nextCi = edges[top.edgeIdx] as number;
        top.edgeIdx += 1;
        if (visitState.get(nextCi) === undefined) {
          visitState.set(nextCi, 1);
          dfsStack.push({ ci: nextCi, edgeIdx: 0 });
        }
      } else {
        dfsStack.pop();
        visitState.set(top.ci, 2);
        evalOrder.push(top.ci);
      }
    }
  }

  // Initialize per-function `tidParam` and `baseParam` requirements:
  // - Root functions whose signature matches `tidParam` / `baseParam` enforce immutability directly.
  // - Internal helpers (and roots omitting `tidParam` / `baseParam`) start with `{ hasTid: false, base: empty }`
  //   and upgrade monotonically ONLY if they (directly or transitively) access `thread_private` or a dynamic base region.
  const reqTidByCode = new Map<number, boolean>();
  const reqBaseByCode = new Map<number, Set<number>>();
  for (let i = 0; i < evalOrder.length; i++) {
    const ci = evalOrder[i] as number;
    if (rootCodeSet.has(ci)) {
      reqTidByCode.set(ci, canTakeTid.get(ci) === true);
      reqBaseByCode.set(ci, new Set<number>(canTakeBase.get(ci) ?? []));
    } else {
      reqTidByCode.set(ci, false);
      reqBaseByCode.set(ci, new Set<number>());
    }
  }

  const runFunc = (ci: number, hasTidFlag: boolean, baseSet: ReadonlySet<number>): FuncOwnershipOutcome => {
    return verifySingleFuncOwnership({
      mod,
      body: mod.codes[ci]!,
      codeIdx: ci,
      spec,
      profile,
      addrLimit,
      isMemory64,
      importedFuncs,
      tableAnalysis,
      analyzedCodeSet,
      reqTidByCode,
      reqBaseByCode,
      hasTid: hasTidFlag,
      activeBaseParams: baseSet,
      cfg: cfgByCode.get(ci)!,
      workBudget,
      reportedWorkLimit,
    });
  };

  const memOpsByCode = new Map<number, number>();
  const maxPasses = evalOrder.length * (2 + dynamicBaseParams.length) + 2;
  let convergedAll = false;

  for (let pass = 0; pass < maxPasses; pass++) {
    let changed = false;
    for (let i = 0; i < evalOrder.length; i++) {
      const ci = evalOrder[i] as number;
      let curTid = reqTidByCode.get(ci) === true;
      let curBase = reqBaseByCode.get(ci)!;
      const maxTid = canTakeTid.get(ci) === true;
      const maxBase = canTakeBase.get(ci)!;

      let outcome = runFunc(ci, curTid, curBase);
      // Handle explicit callee `needs_tid` / `needs_base` upgrades cleanly in-place.
      let localUpgrades = 0;
      const maxLocalUpgrades = 2 + dynamicBaseParams.length;
      while (!outcome.ok && localUpgrades < maxLocalUpgrades) {
        if (outcome.reason === "needs_tid" && maxTid && !curTid) {
          curTid = true;
          reqTidByCode.set(ci, true);
          changed = true;
          localUpgrades += 1;
          outcome = runFunc(ci, curTid, curBase);
          continue;
        }
        if (
          outcome.reason === "needs_base" &&
          outcome.neededBaseParam !== undefined &&
          maxBase.has(outcome.neededBaseParam) &&
          !curBase.has(outcome.neededBaseParam)
        ) {
          curBase.add(outcome.neededBaseParam);
          changed = true;
          localUpgrades += 1;
          outcome = runFunc(ci, curTid, curBase);
          continue;
        }
        break;
      }

      if (!outcome.ok && outcome.reason === "upgradeable") {
        // Try minimal capability upgrades (`tid` alone, `base_param`s alone, then both) when the function signature supports them.
        const trials: { tryTid: boolean; tryBase: Set<number> }[] = [];
        const canAddTid = hasAnyThreadPrivate && maxTid && !curTid;
        const canAddBase = maxBase.size > curBase.size;
        if (canAddTid) trials.push({ tryTid: true, tryBase: new Set<number>(curBase) });
        if (canAddBase) trials.push({ tryTid: curTid, tryBase: new Set<number>(maxBase) });
        if (canAddTid && canAddBase) trials.push({ tryTid: true, tryBase: new Set<number>(maxBase) });

        let bestFailure: WasmOwnershipResult = outcome.result;
        let resolved = false;
        for (let t = 0; t < trials.length; t++) {
          const tr = trials[t]!;
          const trRes = runFunc(ci, tr.tryTid, tr.tryBase);
          if (trRes.ok) {
            curTid = tr.tryTid;
            curBase = tr.tryBase;
            reqTidByCode.set(ci, curTid);
            reqBaseByCode.set(ci, curBase);
            changed = true;
            outcome = trRes;
            resolved = true;
            break;
          }
          if (!trRes.result.ok && trRes.result.code === "ownership-budget-exceeded") {
            return trRes.result;
          }
          bestFailure = trRes.result;
        }
        if (!resolved) {
          return bestFailure;
        }
      }

      if (!outcome.ok) {
        return outcome.result;
      }
      memOpsByCode.set(ci, outcome.checkedMemOps);
    }
    if (!changed) {
      convergedAll = true;
      break;
    }
  }

  if (!convergedAll) {
    return makeWorkBudgetExceeded(reportedWorkLimit, null, null);
  }

  const checkedFuncs = evalOrder.length;
  let checkedMemOps = 0;
  for (let i = 0; i < evalOrder.length; i++) {
    checkedMemOps += memOpsByCode.get(evalOrder[i] as number) ?? 0;
  }

  const assumptions: string[] = [
    `host launches at most ${String(spec.maxThreads)} concurrent workers with distinct tid in [0, ${String(spec.maxThreads)})`,
    "host performs no concurrent writes to shared_ro regions during worker execution",
    "host accesses to atomic_only regions use atomic operations only (no concurrent non-atomic host reads or writes during worker execution)",
    "host performs no concurrent reads or writes to thread_private regions during worker execution",
    "no unmodeled host callbacks or external agents mutate linear memory concurrently",
  ];
  for (let bi = 0; bi < dynamicBaseParams.length; bi++) {
    const bp = dynamicBaseParams[bi] as number;
    assumptions.push(
      `host passes the identical shared base_param ${String(bp)} value to all concurrent workers across tid in [0, ${String(spec.maxThreads)})`,
    );
  }
  for (let i = 0; i < spec.regions.length; i++) {
    const r = spec.regions[i]!;
    if (r.baseParam !== undefined) {
      if (r.kind === "thread_private") {
        assumptions.push(
          `host passes identical shared base_param ${String(r.baseParam)} across all concurrent workers for thread_private region "${r.name}" such that [shared_param_${String(r.baseParam)} + ${String(r.base)}, shared_param_${String(r.baseParam)} + ${String(r.base + r.size)}) is in linear memory bounds, non-wrapping, pairwise disjoint from all other declared ownership regions, and partitions into disjoint per-thread slices of stride ${String(r.stride ?? 0)} across tid in [0, ${String(spec.maxThreads)})`,
        );
      } else {
        assumptions.push(
          `host passes identical shared base_param ${String(r.baseParam)} across all concurrent workers for ${r.kind} region "${r.name}" such that [shared_param_${String(r.baseParam)} + ${String(r.base)}, shared_param_${String(r.baseParam)} + ${String(r.base + r.size)}) is in linear memory bounds, non-wrapping, and pairwise disjoint from all other declared ownership regions`,
        );
      }
    }
  }
  return {
    ok: true,
    race_freedom: "verified-static-conditional",
    ownership_partition: spec,
    assumptions,
    checked_functions: checkedFuncs,
    checked_memory_ops: checkedMemOps,
  };
}
