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
 *    forwarded verbatim across internal calls.
 *  - Zero unmodeled imported function callbacks (`imp.kind === "func"` refused fail-closed).
 *  - Zero `memory.grow` or unproved bulk-memory (`memory.copy`/`memory.fill`/`memory.init`) writes.
 */
import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import type { WasmDecodedCodeBody, WasmDecodedModule, WasmInsn } from "./decode.ts";
import { safeU64Pages, type WasmProfile } from "./types.ts";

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

type OwnershipVal =
  | { readonly kind: "top" }
  | { readonly kind: "const"; readonly min: number; readonly max: number }
  | { readonly kind: "tid" }
  | { readonly kind: "tid_scaled"; readonly scale: number }
  | {
      readonly kind: "param_addr";
      readonly param: number;
      readonly offMin: number;
      readonly offMax: number;
    }
  | {
      readonly kind: "private_addr";
      readonly baseParam?: number;
      readonly base: number;
      readonly stride: number;
      readonly offMin: number;
      readonly offMax: number;
    };

const TOP_VAL: OwnershipVal = { kind: "top" };

function joinVal(a: OwnershipVal, b: OwnershipVal): OwnershipVal {
  if (a.kind === "top" || b.kind === "top") return TOP_VAL;
  if (a.kind === "tid" && b.kind === "tid") return a;
  if (a.kind === "tid_scaled" && b.kind === "tid_scaled" && a.scale === b.scale) return a;
  if (a.kind === "const" && b.kind === "const") {
    return { kind: "const", min: Math.min(a.min, b.min), max: Math.max(a.max, b.max) };
  }
  if (a.kind === "param_addr" && b.kind === "param_addr" && a.param === b.param) {
    return {
      kind: "param_addr",
      param: a.param,
      offMin: Math.min(a.offMin, b.offMin),
      offMax: Math.max(a.offMax, b.offMax),
    };
  }
  if (
    a.kind === "private_addr" &&
    b.kind === "private_addr" &&
    a.baseParam === b.baseParam &&
    a.base === b.base &&
    a.stride === b.stride
  ) {
    return {
      kind: "private_addr",
      ...(a.baseParam !== undefined ? { baseParam: a.baseParam } : {}),
      base: a.base,
      stride: a.stride,
      offMin: Math.min(a.offMin, b.offMin),
      offMax: Math.max(a.offMax, b.offMax),
    };
  }
  return TOP_VAL;
}

function popVal(stack: OwnershipVal[], minDepth: number): OwnershipVal {
  return stack.length > minDepth ? (stack.pop() as OwnershipVal) : TOP_VAL;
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
    const effMin = addrVal.offMin + effOffset;
    const effMax = addrVal.offMax + effOffset;
    const effEnd = effMax + cls.width;
    if (!Number.isSafeInteger(effMin) || !Number.isSafeInteger(effMax) || !Number.isSafeInteger(effEnd)) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `${insn.mnemonic} private address offset overflows safe integer bounds`,
        funcIndex,
        offset: insn.offset,
      };
    }
    // Find matching declared `thread_private` region with exact `(baseParam, base, stride)`
    for (let i = 0; i < spec.regions.length; i++) {
      const r = spec.regions[i]!;
      if (r.kind !== "thread_private") continue;
      if (r.baseParam !== addrVal.baseParam) continue;
      const stride = r.stride ?? 0;
      if (addrVal.base < r.base || addrVal.base >= r.base + r.size || addrVal.stride !== stride) continue;
      const relBase = addrVal.base - r.base;
      const sliceMin = relBase + effMin;
      const sliceEnd = relBase + effEnd;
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
    return {
      ok: false,
      code: "ownership-violation",
      message: `${insn.mnemonic} private address (base=${String(addrVal.base)}, stride=${String(addrVal.stride)}) matches no declared thread_private region`,
      funcIndex,
      offset: insn.offset,
    };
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
  if (addrVal.kind === "const") {
    const lo = addrVal.min + effOffset;
    const hi = addrVal.max + effOffset + cls.width;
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

  let checkedFuncs = 0;
  let checkedMemOps = 0;
  let totalCheckedInsns = 0;
  const maxTotalInsns =
    options?.maxTotalInstructions !== undefined && options.maxTotalInstructions > 0
      ? options.maxTotalInstructions
      : MAX_OWNERSHIP_TOTAL_INSNS;

  const importedFuncs = countImportedFuncs(mod);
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
    if (spec.tidParam >= ft.params.length) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `function ${String(body.funcIndex)} has ${String(ft.params.length)} params, missing tid_param ${String(spec.tidParam)}`,
        funcIndex: body.funcIndex,
        offset: body.bodyOffset,
      };
    }
    const tidType = ft.params[spec.tidParam];
    const expectedTidType = profile.memory.addressType;
    if (tidType !== expectedTidType) {
      return {
        ok: false,
        code: "ownership-violation",
        message: `function ${String(body.funcIndex)} tid_param ${String(spec.tidParam)} has type ${String(tidType)}, expected ${expectedTidType}`,
        funcIndex: body.funcIndex,
        offset: body.bodyOffset,
      };
    }
    for (let bi = 0; bi < dynamicBaseParams.length; bi++) {
      const bp = dynamicBaseParams[bi] as number;
      if (bp >= ft.params.length) {
        return {
          ok: false,
          code: "ownership-violation",
          message: `function ${String(body.funcIndex)} has ${String(ft.params.length)} params, missing dynamic base_param ${String(bp)}`,
          funcIndex: body.funcIndex,
          offset: body.bodyOffset,
        };
      }
      if (ft.params[bp] !== expectedTidType) {
        return {
          ok: false,
          code: "ownership-violation",
          message: `function ${String(body.funcIndex)} base_param ${String(bp)} has type ${String(ft.params[bp])}, expected ${expectedTidType}`,
          funcIndex: body.funcIndex,
          offset: body.bodyOffset,
        };
      }
    }

    // Initialize local abstract environment (`tidParam` = `{ kind: "tid" }`, declared `base_param`s = `{ kind: "param_addr" }`, other params = `top`, locals = `const 0`).
    if (!chargeWork(workBudget, body.locals.length)) {
      return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, body.bodyOffset);
    }
    let totalLocals = ft.params.length;
    for (let li = 0; li < body.locals.length; li++) {
      totalLocals += body.locals[li]!.count;
      if (totalLocals > profile.maxLocals) {
        return {
          ok: false,
          code: "ownership-budget-exceeded",
          message: `function ${String(body.funcIndex)} declares >${String(profile.maxLocals)} locals, exceeding profile budget`,
          funcIndex: body.funcIndex,
          offset: body.bodyOffset,
        };
      }
    }
    if (!chargeWork(workBudget, totalLocals)) {
      return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, body.bodyOffset);
    }
    const locals: OwnershipVal[] = [];
    for (let li = 0; li < totalLocals; li++) {
      if (li === spec.tidParam) locals.push({ kind: "tid" });
      else if (dynamicBaseParamSet.has(li)) locals.push({ kind: "param_addr", param: li, offMin: 0, offMax: 0 });
      else if (li < ft.params.length) locals.push(TOP_VAL);
      else locals.push({ kind: "const", min: 0, max: 0 });
    }

    // Linear O(insns) pre-pass: record the highest instruction index where each local is written.
    if (!chargeWork(workBudget, body.insns.length)) {
      return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, body.bodyOffset);
    }
    const lastWritePos = new Map<number, number>();
    for (let ii = 0; ii < body.insns.length; ii++) {
      const jInsn = body.insns[ii] as WasmInsn;
      if ((jInsn.opcode === 0x21 || jInsn.opcode === 0x22) && jInsn.imm.kind === "u32") {
        lastWritePos.set(jInsn.imm.value, ii);
      }
    }
    // Subset of locals written somewhere in the function whose current abstract value is non-TOP.
    if (!chargeWork(workBudget, lastWritePos.size)) {
      return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, body.bodyOffset);
    }
    const activeMutatedLocals = new Set<number>();
    for (const li of lastWritePos.keys()) {
      if (li !== spec.tidParam && !dynamicBaseParamSet.has(li) && li < locals.length && (locals[li] as OwnershipVal).kind !== "top") {
        activeMutatedLocals.add(li);
      }
    }
    const setLocalVal = (li: number, v: OwnershipVal): void => {
      if (li >= locals.length) return;
      locals[li] = v;
      if (li !== spec.tidParam && !dynamicBaseParamSet.has(li) && lastWritePos.has(li)) {
        if (v.kind === "top") activeMutatedLocals.delete(li);
        else activeMutatedLocals.add(li);
      }
    };

    const vstack: OwnershipVal[] = [];
    type CtrlFrame = {
      readonly op: number;
      readonly savedLocals: OwnershipVal[];
      thenLocals: OwnershipVal[] | null;
      exitLocals: OwnershipVal[] | null;
      readonly stackDepth: number;
      readonly resultCount: number;
      readonly savedParams: OwnershipVal[] | null;
    };
    const ctrlStack: CtrlFrame[] = [];
    const currentMinDepth = (): number =>
      ctrlStack.length > 0 ? (ctrlStack[ctrlStack.length - 1] as CtrlFrame).stackDepth : 0;
    const mergeBranchToLabel = (depth: number): boolean => {
      const targetIdx = ctrlStack.length - 1 - depth;
      if (targetIdx < 0) return true;
      const frame = ctrlStack[targetIdx] as CtrlFrame;
      if (frame.op === 0x03) return true; // loop branch jumps back to header (already widened)
      if (!chargeWork(workBudget, locals.length)) return false;
      if (frame.exitLocals === null) {
        frame.exitLocals = locals.slice();
      } else {
        for (let li = 0; li < locals.length; li++) {
          frame.exitLocals[li] = joinVal(frame.exitLocals[li] as OwnershipVal, locals[li] as OwnershipVal);
        }
      }
      return true;
    };

    for (let ii = 0; ii < body.insns.length; ii++) {
      const insn = body.insns[ii] as WasmInsn;
      if (!chargeWork(workBudget, 1)) {
        return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
      }
      const op = insn.opcode;
      const minD = currentMinDepth();

      // Refuse `memory.grow` (0x40) — dynamic shared memory resizing breaks static bounds.
      if (op === 0x40) {
        return {
          ok: false,
          code: "ownership-violation",
          message: "memory.grow is disallowed under static race-freedom verification",
          funcIndex: body.funcIndex,
          offset: insn.offset,
        };
      }
      // Refuse unmodeled bulk-memory mutations (`memory.init` 0x08, `memory.copy` 0x0a, `memory.fill` 0x0b)
      if (op === 0xfc && insn.subOpcode !== null && (insn.subOpcode === 0x08 || insn.subOpcode === 0x0a || insn.subOpcode === 0x0b)) {
        return {
          ok: false,
          code: "ownership-violation",
          message: `${insn.mnemonic} is disallowed under static race-freedom verification`,
          funcIndex: body.funcIndex,
          offset: insn.offset,
        };
      }

      // Structured control flow: frame-isolated stack + typed-block param handling + loop widening to TOP
      if (op === 0x02 || op === 0x03 || op === 0x04) {
        if (ctrlStack.length >= 1024) {
          return {
            ok: false,
            code: "ownership-budget-exceeded",
            message: "control-flow nesting depth exceeds unified limit (1024)",
            funcIndex: body.funcIndex,
            offset: insn.offset,
          };
        }
        const arity = resolveBlockTypeArity(insn, mod);
        if (arity === null) {
          return {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} has invalid blocktype`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          };
        }
        const ctrlWork = arity.params * 2 + locals.length + (op === 0x03 ? activeMutatedLocals.size : 0);
        if (!chargeWork(workBudget, ctrlWork)) {
          return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
        }
        if (op === 0x04) popVal(vstack, minD); // if condition
        const entryParams: OwnershipVal[] = new Array<OwnershipVal>(arity.params);
        for (let pi = arity.params - 1; pi >= 0; pi--) {
          entryParams[pi] = popVal(vstack, minD);
        }
        const frameStackDepth = vstack.length;
        if (op === 0x03) {
          // Loop: widen EVERY loop-carried stack parameter to TOP (sound fixpoint across back-edges!)
          for (let pi = 0; pi < arity.params; pi++) {
            vstack.push(TOP_VAL);
          }
          // Linear-time loop local widening: only visit currently non-TOP mutated locals written at/after `ii`.
          const toWipe: number[] = [];
          for (const li of activeMutatedLocals) {
            const lastPos = lastWritePos.get(li);
            if (lastPos !== undefined && lastPos > ii) {
              toWipe.push(li);
            }
          }
          for (let wi = 0; wi < toWipe.length; wi++) {
            setLocalVal(toWipe[wi] as number, TOP_VAL);
          }
        } else {
          // Forward-only `block` / `if`: preserve popped entry params inside the new frame
          for (let pi = 0; pi < arity.params; pi++) {
            vstack.push(entryParams[pi] as OwnershipVal);
          }
        }
        ctrlStack.push({
          op,
          savedLocals: locals.slice(),
          thenLocals: null,
          exitLocals: null,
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
            return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
          }
          top.thenLocals = locals.slice();
          for (let li = 0; li < locals.length; li++) {
            setLocalVal(li, top.savedLocals[li] as OwnershipVal);
          }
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
            return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
          }
          const other = frame.thenLocals ?? frame.savedLocals;
          for (let li = 0; li < locals.length; li++) {
            let joined = joinVal(locals[li] as OwnershipVal, other[li] as OwnershipVal);
            if (frame.exitLocals !== null) {
              joined = joinVal(joined, frame.exitLocals[li] as OwnershipVal);
            }
            setLocalVal(li, joined);
          }
          vstack.length = frame.stackDepth;
          for (let ri = 0; ri < frame.resultCount; ri++) {
            vstack.push(TOP_VAL);
          }
        }
        continue;
      }

      // Locals (enforce strict immutability of `tidParam` and declared dynamic `base_param`s)
      if (op === 0x20 && insn.imm.kind === "u32") {
        const idx = insn.imm.value;
        vstack.push(idx < locals.length ? (locals[idx] as OwnershipVal) : TOP_VAL);
        continue;
      }
      if ((op === 0x21 || op === 0x22) && insn.imm.kind === "u32") {
        const idx = insn.imm.value;
        if (idx === spec.tidParam) {
          return {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} mutates immutable worker tid_param ${String(spec.tidParam)}`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          };
        }
        if (dynamicBaseParamSet.has(idx)) {
          return {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} mutates immutable dynamic region base_param ${String(idx)}`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          };
        }
        const v = popVal(vstack, minD);
        setLocalVal(idx, v);
        if (op === 0x22) vstack.push(v);
        continue;
      }

      // Calls and tail calls: refuse imported calls, index defined functions properly, require immutable `tid` and `base_param`s forwarded verbatim.
      if ((op === 0x10 || op === 0x12) && insn.imm.kind === "u32") {
        const calleeIdx = insn.imm.value;
        const calleeDefIdx = calleeIdx - importedFuncs;
        if (calleeDefIdx < 0 || calleeDefIdx >= mod.functions.length) {
          return {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} to imported or out-of-range func ${String(calleeIdx)} is disallowed under static race-freedom verification`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          };
        }
        const calleeTypeIdx = mod.functions[calleeDefIdx];
        const calleeFt = calleeTypeIdx !== undefined ? mod.types[calleeTypeIdx] : undefined;
        if (calleeFt === undefined || spec.tidParam >= calleeFt.params.length) {
          return {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} to func ${String(calleeIdx)} lacks tid_param ${String(spec.tidParam)}`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          };
        }
        if (!chargeWork(workBudget, calleeFt.params.length + calleeFt.results.length + dynamicBaseParams.length)) {
          return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
        }
        const argVals: OwnershipVal[] = new Array<OwnershipVal>(calleeFt.params.length);
        for (let ai = calleeFt.params.length - 1; ai >= 0; ai--) {
          argVals[ai] = popVal(vstack, minD);
        }
        if (argVals[spec.tidParam]!.kind !== "tid") {
          return {
            ok: false,
            code: "ownership-violation",
            message: `${insn.mnemonic} to func ${String(calleeIdx)} does not forward immutable worker tid in parameter ${String(spec.tidParam)}`,
            funcIndex: body.funcIndex,
            offset: insn.offset,
          };
        }
        for (let bi = 0; bi < dynamicBaseParams.length; bi++) {
          const bp = dynamicBaseParams[bi] as number;
          if (bp >= calleeFt.params.length) {
            return {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} to func ${String(calleeIdx)} lacks dynamic base_param ${String(bp)}`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            };
          }
          const av = argVals[bp]!;
          if (av.kind !== "param_addr" || av.param !== bp || av.offMin !== 0 || av.offMax !== 0) {
            return {
              ok: false,
              code: "ownership-violation",
              message: `${insn.mnemonic} to func ${String(calleeIdx)} does not forward immutable dynamic base_param ${String(bp)} verbatim`,
              funcIndex: body.funcIndex,
              offset: insn.offset,
            };
          }
        }
        if (op === 0x12) {
          vstack.length = minD;
        } else {
          for (let ri = 0; ri < calleeFt.results.length; ri++) vstack.push(TOP_VAL);
        }
        continue;
      }
      if (op === 0x11 || op === 0x13) {
        return {
          ok: false,
          code: "ownership-violation",
          message: `${insn.mnemonic} is disallowed under static race-freedom verification`,
          funcIndex: body.funcIndex,
          offset: insn.offset,
        };
      }

      // Constants
      if (op === 0x41 && insn.imm.kind === "i32") {
        const v = insn.imm.value >>> 0;
        vstack.push({ kind: "const", min: v, max: v });
        continue;
      }
      if (op === 0x42 && insn.imm.kind === "i64") {
        if (insn.imm.hi === 0) {
          const v = insn.imm.lo >>> 0;
          vstack.push({ kind: "const", min: v, max: v });
        } else {
          vstack.push(TOP_VAL);
        }
        continue;
      }

      // Arithmetic for private-slice address construction:
      // `tid * stride`, `tid << k`, `(tid * stride) + base`, `private_addr + bounded_offset`, `x & mask`, `x % k`
      if (op === 0x6c || op === 0x7e) {
        // i32.mul / i64.mul
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        if (a.kind === "tid" && b.kind === "const" && b.min === b.max && b.min > 0) {
          vstack.push({ kind: "tid_scaled", scale: b.min });
        } else if (b.kind === "tid" && a.kind === "const" && a.min === a.max && a.min > 0) {
          vstack.push({ kind: "tid_scaled", scale: a.min });
        } else if (a.kind === "const" && b.kind === "const" && a.max * b.max < addrLimit) {
          vstack.push({ kind: "const", min: a.min * b.min, max: a.max * b.max });
        } else {
          vstack.push(TOP_VAL);
        }
        continue;
      }
      if (op === 0x74 || op === 0x86) {
        // i32.shl / i64.shl
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        if (a.kind === "tid" && b.kind === "const" && b.min === b.max && b.min >= 0 && b.min <= 20) {
          vstack.push({ kind: "tid_scaled", scale: 1 << b.min });
        } else if (a.kind === "const" && b.kind === "const" && b.min === b.max && b.min >= 0 && b.min <= 20) {
          const factor = 1 << b.min;
          if (a.max * factor < addrLimit) {
            vstack.push({ kind: "const", min: a.min * factor, max: a.max * factor });
          } else {
            vstack.push(TOP_VAL);
          }
        } else {
          vstack.push(TOP_VAL);
        }
        continue;
      }
      if (op === 0x6a || op === 0x7c) {
        // i32.add / i64.add
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        if (a.kind === "const" && b.kind === "const") {
          const mx = a.max + b.max;
          vstack.push(mx < addrLimit ? { kind: "const", min: a.min + b.min, max: mx } : TOP_VAL);
        } else if (a.kind === "param_addr" && b.kind === "const" && a.offMax + b.max < addrLimit) {
          vstack.push({ kind: "param_addr", param: a.param, offMin: a.offMin + b.min, offMax: a.offMax + b.max });
        } else if (b.kind === "param_addr" && a.kind === "const" && b.offMax + a.max < addrLimit) {
          vstack.push({ kind: "param_addr", param: b.param, offMin: b.offMin + a.min, offMax: b.offMax + a.max });
        } else if (a.kind === "param_addr" && b.kind === "tid_scaled") {
          vstack.push({
            kind: "private_addr",
            baseParam: a.param,
            base: a.offMin,
            stride: b.scale,
            offMin: 0,
            offMax: a.offMax - a.offMin,
          });
        } else if (b.kind === "param_addr" && a.kind === "tid_scaled") {
          vstack.push({
            kind: "private_addr",
            baseParam: b.param,
            base: b.offMin,
            stride: a.scale,
            offMin: 0,
            offMax: b.offMax - b.offMin,
          });
        } else if (a.kind === "tid_scaled" && b.kind === "const" && b.min === b.max) {
          vstack.push({ kind: "private_addr", base: b.min, stride: a.scale, offMin: 0, offMax: 0 });
        } else if (b.kind === "tid_scaled" && a.kind === "const" && a.min === a.max) {
          vstack.push({ kind: "private_addr", base: a.min, stride: b.scale, offMin: 0, offMax: 0 });
        } else if (a.kind === "private_addr" && b.kind === "const" && a.offMax + b.max < addrLimit) {
          vstack.push({
            kind: "private_addr",
            ...(a.baseParam !== undefined ? { baseParam: a.baseParam } : {}),
            base: a.base,
            stride: a.stride,
            offMin: a.offMin + b.min,
            offMax: a.offMax + b.max,
          });
        } else if (b.kind === "private_addr" && a.kind === "const" && b.offMax + a.max < addrLimit) {
          vstack.push({
            kind: "private_addr",
            ...(b.baseParam !== undefined ? { baseParam: b.baseParam } : {}),
            base: b.base,
            stride: b.stride,
            offMin: b.offMin + a.min,
            offMax: b.offMax + a.max,
          });
        } else {
          vstack.push(TOP_VAL);
        }
        continue;
      }
      if (op === 0x71 || op === 0x83) {
        // i32.and / i64.and — upper-bounds arbitrary index when masked by constant `mask`
        const b = popVal(vstack, minD);
        const a = popVal(vstack, minD);
        if (b.kind === "const" && b.min === b.max && b.max >= 0) {
          vstack.push({ kind: "const", min: 0, max: b.max });
        } else if (a.kind === "const" && a.min === a.max && a.max >= 0) {
          vstack.push({ kind: "const", min: 0, max: a.max });
        } else {
          vstack.push(TOP_VAL);
        }
        continue;
      }
      if (op === 0x70 || op === 0x82) {
        // i32.rem_u / i64.rem_u — upper-bounds arbitrary index to `[0, divisor - 1]`
        const b = popVal(vstack, minD);
        popVal(vstack, minD);
        if (b.kind === "const" && b.min === b.max && b.min > 0) {
          vstack.push({ kind: "const", min: 0, max: b.min - 1 });
        } else {
          vstack.push(TOP_VAL);
        }
        continue;
      }

      // Memory operations (scalar, SIMD, atomic): classify and enforce ownership strictly!
      const memCls = classifyWasmMemOp(insn);
      if (memCls !== null) {
        checkedMemOps += 1;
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
            code: "ownership-violation",
            funcIndex: body.funcIndex,
            offset: insn.offset,
            message: `${insn.mnemonic} accesses memory ${String(memIdx)}; ownership partition models shared memory 0 only`,
          };
        }
        // Pop value operands above the base address:
        let addrVal: OwnershipVal;
        if (op === 0xfe && insn.subOpcode !== null && insn.subOpcode >= 0x48 && insn.subOpcode <= 0x4e) {
          // cmpxchg: [addr, expected, replacement] -> [old]
          popVal(vstack, minD);
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else if (op === 0xfe && (insn.subOpcode === 0x01 || insn.subOpcode === 0x02)) {
          // memory.atomic.wait32/64: [addr, expected, timeout] -> [i32]
          popVal(vstack, minD);
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else if (op === 0xfe && insn.subOpcode === 0x00) {
          // memory.atomic.notify: [addr, count] -> [i32]
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else if (op === 0xfd && insn.subOpcode !== null && insn.subOpcode >= 0x54 && insn.subOpcode <= 0x5b) {
          // v128.load/store_lane: [addr, vec] -> [vec] / []
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else if (memCls.isWrite) {
          // store / atomic store / atomic rmw: [addr, val] -> [] / [old]
          popVal(vstack, minD);
          addrVal = popVal(vstack, minD);
        } else {
          // load: [addr] -> [val]
          addrVal = popVal(vstack, minD);
        }

        if (!chargeWork(workBudget, spec.regions.length)) {
          return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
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
          profile.memory.addressType === "i64",
        );
        if (violation !== null) return violation;

        // Push result if op produces a value
        const producesResult =
          !memCls.isWrite ||
          (op === 0xfe && insn.subOpcode !== null && (insn.subOpcode <= 0x02 || insn.subOpcode >= 0x1e));
        if (producesResult) vstack.push(TOP_VAL);
        continue;
      }

      // Drop / nop / fence / return / br / other scalar ops: conservatively maintain frame-isolated stack
      if (op === 0x1a) {
        popVal(vstack, minD);
        continue;
      }
      if (op === 0x01 || (op === 0xfe && insn.subOpcode === 0x03)) {
        continue;
      }
      if (op === 0x0d) {
        // br_if pops condition and may jump to target label
        popVal(vstack, minD);
        if (insn.imm.kind === "u32" && !mergeBranchToLabel(insn.imm.value)) {
          return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
        }
        continue;
      }
      if (op === 0x0c) {
        if (insn.imm.kind === "u32" && !mergeBranchToLabel(insn.imm.value)) {
          return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
        }
        vstack.length = minD;
        continue;
      }
      if (op === 0x0e) {
        popVal(vstack, minD);
        if (insn.imm.kind === "br_table") {
          if (!chargeWork(workBudget, insn.imm.targets.length + 1)) {
            return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
          }
          const seenDepths = new Set<number>();
          for (let ti = 0; ti < insn.imm.targets.length; ti++) {
            const depth = insn.imm.targets[ti] as number;
            if (seenDepths.has(depth)) continue;
            seenDepths.add(depth);
            if (!mergeBranchToLabel(depth)) {
              return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
            }
          }
          if (!seenDepths.has(insn.imm.defaultTarget) && !mergeBranchToLabel(insn.imm.defaultTarget)) {
            return makeWorkBudgetExceeded(reportedWorkLimit, body.funcIndex, insn.offset);
          }
        }
        vstack.length = minD;
        continue;
      }
      if (op === 0x0f || op === 0x00) {
        vstack.length = minD;
        continue;
      }
      // Unmodeled value-producing/consuming op: fail-safe conservative wipe of current frame to TOP
      vstack.length = minD;
      vstack.push(TOP_VAL);
    }

    checkedFuncs += 1;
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
