/**
 * Sound wasm32 Core + Bulk + SIMD128 symbolic executor and SMT-LIB2 verification-condition
 * emitter over `zerolang`'s `decodeWasmModule` IR (`src/wasm/decode.ts`).
 *
 * Design invariants:
 * - Zero `BigInt` (`scriptc --strict` + Node 24 parity).
 * - Models typed wasm32 locals (`i32`, `i64`, `v128`), operand stack, structured control
 *   flow (`block`, `loop`, `if`, `else`, `end`, `br`, `br_if`, `return`, `unreachable`),
 *   flat 32-bit byte-addressed linear memory `(Array (_ BitVec 32) (_ BitVec 8))`, exact
 *   in-bounds trap-freedom VCs for every load/store/memory.fill (`addr + offset + w <= memBytes`),
 *   and Fixed-Width SIMD128 (`v128.load`, `v128.store`, `i8x16.splat`, `i8x16.eq/ne/lt_u/le_u`,
 *   `v128.and/or/xor/not/andnot/bitselect`, `v128.any_true`, `i8x16.all_true`, `i8x16.bitmask`).
 * - Fail-closed on any unmodeled instruction, missing loop invariant, missing ranking
 *   measure, or reachable trap (`unreachable` or out-of-bounds linear memory access).
 */

import { createHash } from "node:crypto";
import { isWasmStructuralDelimiter } from "../../coverage/map.ts";
import { decodeWasmModule, type WasmDecodedCodeBody, type WasmDecodedModule, type WasmInsn } from "../../wasm/decode.ts";
import { verifyWasmThreadsOwnership, type WasmOwnershipSpec } from "../../wasm/ownership.ts";
import { WASM32_THREADS_PROFILE, WASM64_THREADS_PROFILE } from "../../wasm/targets.ts";
import { validateWasmModuleBytes } from "../../wasm/validate.ts";
import {
  MAX_WASM_RG_OBS_PER_PATH,
  buildOwnedOrReadOnlyByteCond,
  buildRgDynamicSetupObligations,
  buildRgGuaranteeObligation,
  buildRgRelationsNonVacuityChecks,
  buildRgRelyAssumption,
  isConditionalConcurrencyModel,
  validateRgInvariantsAgainstOwnership,
  type WasmRelyGuaranteeSpec,
  type WasmRgBits,
  type WasmRgObservation,
  type WasmRgResolvedEnv,
} from "./wasm-threads-rg.ts";
import {
  EMPTY_WASM_FEATURES,
  normalizeWasmFeatures,
  type WasmFeatureSet,
  type WasmFuncType,
  type WasmValType,
} from "../../wasm/types.ts";
import type { ProofPathArm } from "./attestation.ts";
import { MAX_CUTPOINTS, collectFoldsReferencedByPremiseStage, collectUsedFoldNames, computeFoldEarliestRequiresUse, type HintInvariant, type ProofHints, type WasmCalleeSummaryHint } from "./hints.ts";
import type { EntryWitnessArmQuery, EntryWitnessPathRecord, EntryWitnessPlan } from "./path-coverage.ts";
import {
  extractDeclaredConstNames,
  renameSmtSymbols,
  sha256SmtText,
  type RelaxedChoiceRole,
  type RelaxedChoiceSiteInfo,
  type RelaxedDivergenceBranchDetail,
  type RelaxedDivergenceParamSymbol,
  type RelaxedDivergencePlan,
  type RelaxedDivergenceQuery,
  type RelaxedDivergenceQueryChoice,
} from "./relaxed-divergence.ts";
import {
  MAX_ACYCLIC_STEPS,
  MAX_EXEC_TERM_CHARS,
  MAX_MERGED_FRONTIER_STATES,
  MAX_PATH_STATES,
  MAX_PREMISE_OBL_WORK_CHARS,
  MAX_PRE_ASSERTS_CHARS,
  MAX_TOTAL_SMT_CHARS,
  MAX_VC_CHARS,
  analyzeAcyclicCfg,
  buildCompactIteFromGuards,
  commonRefPrefixLen,
  commonStringPrefixLen,
  isTrivialTwoWayTautology,
  tryHoistGuardedMemStore,
} from "./cfg-merge.ts";
import { computeCutpointSccs, type SmtVc, type SmtVcKind, type VcEmitResult } from "./smt-x64.ts";
import { stepWasmSimd128IntegerInsn } from "./smt-wasm32-simd.ts";
import { packBytesLeCompact, stepWasmFpInsn } from "./smt-wasm32-fp.ts";
import {
  buildFpToBvWitness,
  fpBitsToSmtLit,
  fpFromBvSmt,
  fpNanBvConstraint,
  fpSharedNanWitnessConstraint,
  fpToBvWitnessConstraint,
  lowerFpSpecExprToSmt,
  pruneDeadFpWitnesses,
  splitSmtTopAndClauses,
  type FpWitnessBoundVar,
} from "./fp-smt.ts";
import type { FpSort } from "./fp-ieee.ts";
import {
  foldCountSpecExpr,
  foldElemSort,
  foldElemWidth,
  foldMemKind,
  loadExprSort,
  type RoutineSpec,
  type SpecByteSpanRef,
  type SpecExpr,
  type SpecFold,
  type SpecParam,
  type SpecResult,
  type SpecSort,
  type SpecSpanExpr,
  type U65,
} from "./types.ts";

/**
 * Maximum total locals (params + declared locals) modeled by the WebAssembly SMT prover.
 * Aligned with non-leaf WebAssembly profiles (`profile.maxLocals = 1024`; WebAssembly JS API
 * / V8 / Wasmtime allow up to 50,000 locals per function).
 */
const MAX_LOCALS = 1024;
const MAX_TERM_CHARS = 262_144;
const MAX_SPLIT_PARTS = 128;
const MAX_SPLIT_TOTAL_LINES = 65_536;
const MAX_SPLIT_TOTAL_CHARS = 16_777_216;
const MAX_TOTAL_SPLIT_SMT_CHARS = 134_217_728;

type WasmMergedBranchWitness = {
  insns: number[];
  arms: ProofPathArm[];
  extraDecls: string[];
  extraAsserts: string[];
  path: string[];
};

export type WasmSymType = "i32" | "i64" | "f32" | "f64" | "v128";
export type WasmFpModel = "refuse" | "opaque-bv" | "ieee";
export type WasmProveOptions = {
  fpModel?: WasmFpModel;
  features?: Partial<WasmFeatureSet> | null;
};

type WasmExecLoc =
  | { kind: "at"; idx: number }
  | { kind: "returned" }
  | { kind: "trapped" };

type StackVal = {
  type: WasmSymType;
  expr: string;
  lanes?: string[];
  lanes16?: string[];
  lanes32?: string[];
  /** Exact per-lane predicate when every lane is strictly #xff (true) or #x00 (false). */
  boolLanes?: string[];
};

type CtrlFrame = {
  kind: "func" | "block" | "loop" | "if";
  startIdx: number;
  elseIdx: number;
  endIdx: number;
  stackHeight: number;
  arity: number;
};

type WasmArmPrefix = {
  image_offset: number;
  arm: number;
  declCount: number;
  assertCount: number;
  pathSnapshot: string[];
};

type WasmSelectArm = {
  image_offset: number;
  arm: number;
  cond: string;
  declCount: number;
  assertCount: number;
  pathSnapshot: string[];
  insns?: number[];
};

type WasmCallPrecondCheck = {
  tag: string;
  decls: string[];
  asserts: string[];
  path: string[];
  reqs: string[];
};

type WasmRelaxedChoiceRec = {
  symbol: string;
  mnemonic: string;
  image_offset: number;
  insn_index: number;
  role: RelaxedChoiceRole;
  declIndex: number;
};

type WasmSharedNanRec = {
  symbol: string;
  declIndex: number;
  sort: FpSort;
};

type WasmBranchTraceEntry = {
  image_offset: number;
  insn_index: number;
  mnemonic: string;
  arm: number;
  declCount: number;
};

type WasmSelectCondEntry = {
  image_offset: number;
  insn_index: number;
  condExpr: string;
  declCount: number;
};

type WasmInitialMemLoadRec = {
  addrExpr: string;
  addrSort: string;
  bytes: number;
  valExpr: string;
  valSort: string;
};

type WasmSymState = {
  loc: WasmExecLoc;
  locals: StackVal[];
  globals?: Map<number, StackVal>;
  stack: StackVal[];
  frames: CtrlFrame[];
  mem: string;
  path: string[];
  extraDecls: string[];
  extraAsserts: string[];
  trapChecks: string[];
  rgObs?: WasmRgObservation[];
  rgGuaranteeChecks?: WasmCallPrecondCheck[];
  callPrecondChecks?: WasmCallPrecondCheck[];
  visitedInsns: number[];
  takenArms: ProofPathArm[];
  armPrefixes: WasmArmPrefix[];
  selectArms: WasmSelectArm[];
  approxArms: ProofPathArm[];
  branchTrace: WasmBranchTraceEntry[];
  selectConds: WasmSelectCondEntry[];
  relaxedChoices: WasmRelaxedChoiceRec[];
  sharedNanSyms: WasmSharedNanRec[];
  initialMemLoads: WasmInitialMemLoadRec[];
  overApproximated: boolean;
  exactSnapshot: { declCount: number; assertCount: number; pathLen: number } | null;
  returned: StackVal | null;
  returnedValues?: StackVal[] | null;
  nextFillId: number;
  termBudget: { remaining: number };
  termCache: Map<string, string>;
};

function markWasmOverApproximated(st: WasmSymState): void {
  if (!st.overApproximated) {
    st.exactSnapshot = {
      declCount: st.extraDecls.length,
      assertCount: st.extraAsserts.length,
      pathLen: st.path.length,
    };
    st.overApproximated = true;
  }
}

function chargeWasmChars(budget: { remaining: number }, n: number): boolean {
  budget.remaining -= n;
  return budget.remaining >= 0;
}

/**
 * Hash-cons any non-atomic SMT term as a fresh SSA constant (`<prefix>_t<N>`) and charge
 * `st.termBudget` on every step so symbolic execution stays strictly O(N) DAGs and fails
 * closed on `prove-term-budget` before any exponential string growth can occur.
 */
function shareBySort(st: WasmSymState, smtSort: string, expr: string, prefix: string): string | null {
  if (expr.indexOf("(") < 0) return expr;
  const key = smtSort + ":" + expr;
  const hit = st.termCache.get(key);
  if (hit !== undefined) return hit;
  const sym = prefix + "_t" + String(st.nextFillId);
  st.nextFillId += 1;
  const decl = "(declare-const " + sym + " " + smtSort + ")";
  const eq = "(= " + sym + " " + expr + ")";
  if (!chargeWasmChars(st.termBudget, decl.length + eq.length)) return null;
  st.extraDecls.push(decl);
  st.extraAsserts.push(eq);
  st.termCache.set(key, sym);
  return sym;
}

function shareWasmExpr(st: WasmSymState, type: WasmSymType, expr: string, prefix: string): string | null {
  return shareBySort(st, smtSortOfWasm(type), expr, prefix);
}

function internStackVal(st: WasmSymState, v: StackVal, prefix: string): StackVal | null {
  if (v.type !== "v128") {
    const sh = shareBySort(st, smtSortOfWasm(v.type), v.expr, prefix);
    if (sh === null) return null;
    return sh === v.expr ? v : { type: v.type, expr: sh };
  }
  let changed = false;
  let newLanes = v.lanes;
  if (v.lanes !== undefined) {
    const out: string[] = [];
    for (let i = 0; i < v.lanes.length; i++) {
      const l = v.lanes[i] as string;
      const sh = shareBySort(st, "(_ BitVec 8)", l, prefix);
      if (sh === null) return null;
      if (sh !== l) changed = true;
      out.push(sh);
    }
    newLanes = out;
  }
  let newLanes16 = v.lanes16;
  if (v.lanes16 !== undefined) {
    const out: string[] = [];
    for (let i = 0; i < v.lanes16.length; i++) {
      const l = v.lanes16[i] as string;
      const sh = shareBySort(st, "(_ BitVec 16)", l, prefix);
      if (sh === null) return null;
      if (sh !== l) changed = true;
      out.push(sh);
    }
    newLanes16 = out;
  }
  let newLanes32 = v.lanes32;
  if (v.lanes32 !== undefined) {
    const out: string[] = [];
    for (let i = 0; i < v.lanes32.length; i++) {
      const l = v.lanes32[i] as string;
      const sh = shareBySort(st, "(_ BitVec 32)", l, prefix);
      if (sh === null) return null;
      if (sh !== l) changed = true;
      out.push(sh);
    }
    newLanes32 = out;
  }
  let newBoolLanes = v.boolLanes;
  if (v.boolLanes !== undefined) {
    const out: string[] = [];
    for (let i = 0; i < v.boolLanes.length; i++) {
      const b = v.boolLanes[i] as string;
      const sh = shareBySort(st, "Bool", b, prefix);
      if (sh === null) return null;
      if (sh !== b) changed = true;
      out.push(sh);
    }
    newBoolLanes = out;
  }
  const shExpr = shareBySort(st, "(_ BitVec 128)", v.expr, prefix);
  if (shExpr === null) return null;
  if (shExpr !== v.expr) changed = true;
  if (!changed) return v;
  const res: StackVal = { type: "v128", expr: shExpr };
  if (newLanes !== undefined) res.lanes = newLanes;
  if (newLanes16 !== undefined) res.lanes16 = newLanes16;
  if (newLanes32 !== undefined) res.lanes32 = newLanes32;
  if (newBoolLanes !== undefined) res.boolLanes = newBoolLanes;
  return res;
}

function internStepState(
  st: WasmSymState,
  prevPathLen: number,
  prevTrapLen: number,
  prefix: string,
  isMemory64: boolean = false,
): boolean {
  if (st.mem.indexOf("(") >= 0) {
    const memSort = isMemory64 ? "(Array (_ BitVec 64) (_ BitVec 8))" : "(Array (_ BitVec 32) (_ BitVec 8))";
    const shMem = shareBySort(st, memSort, st.mem, prefix);
    if (shMem === null) return false;
    st.mem = shMem;
  }
  if (st.stack.length > 0) {
    const topIdx = st.stack.length - 1;
    const shTop = internStackVal(st, st.stack[topIdx] as StackVal, prefix);
    if (shTop === null) return false;
    st.stack[topIdx] = shTop;
  }
  if (st.returnedValues !== undefined && st.returnedValues !== null) {
    for (let i = 0; i < st.returnedValues.length; i++) {
      const shRet = internStackVal(st, st.returnedValues[i] as StackVal, prefix);
      if (shRet === null) return false;
      st.returnedValues[i] = shRet;
    }
    st.returned = st.returnedValues.length > 0 ? (st.returnedValues[0] as StackVal) : null;
  } else if (st.returned !== null) {
    const shRet = internStackVal(st, st.returned, prefix);
    if (shRet === null) return false;
    st.returned = shRet;
  }
  for (let i = prevPathLen; i < st.path.length; i++) {
    if (!chargeWasmChars(st.termBudget, (st.path[i] as string).length)) return false;
  }
  for (let i = prevTrapLen; i < st.trapChecks.length; i++) {
    if (!chargeWasmChars(st.termBudget, (st.trapChecks[i] as string).length)) return false;
  }
  return st.termBudget.remaining >= 0;
}

function hexPad(n: number, digits: number): string {
  const s = (n >>> 0).toString(16);
  let pad = "";
  for (let i = s.length; i < digits; i++) pad += "0";
  return pad + s;
}

function bv32(n: number): string {
  return "#x" + hexPad(n >>> 0, 8);
}

function bv33(n: number): string {
  // Non-negative safe int up to 2^32
  const hi = Math.floor(n / 4_294_967_296) & 1;
  const lo = n >>> 0;
  return "(concat " + (hi !== 0 ? "#b1" : "#b0") + " #x" + hexPad(lo, 8) + ")";
}

function bv64Hex(lo: number, hi: number): string {
  return "#x" + hexPad(hi >>> 0, 8) + hexPad(lo >>> 0, 8);
}

function bv64Int(n: number): string {
  if (n < 0) {
    const lo = n >>> 0;
    const hi = Math.floor(n / 4_294_967_296) >>> 0;
    return bv64Hex(lo, hi);
  }
  const lo = n % 4_294_967_296;
  const hi = Math.floor(n / 4_294_967_296) >>> 0;
  return bv64Hex(lo >>> 0, hi);
}

function bv8(n: number): string {
  return "#x" + hexPad(n & 0xff, 2);
}

function bv16(n: number): string {
  return "#x" + hexPad(n & 0xffff, 4);
}

function bvIntMinSort(s: SpecSort): string {
  if (s === "u8") return "#x80";
  if (s === "u16") return "#x8000";
  if (s === "u32") return "#x80000000";
  if (s === "u64") return "#x8000000000000000";
  if (s === "u65") return "(concat #b1 #x0000000000000000)";
  return "#x80000000000000000000000000000000";
}

function bvAllOnesSort(s: SpecSort): string {
  if (s === "u8") return "#xff";
  if (s === "u16") return "#xffff";
  if (s === "u32") return "#xffffffff";
  if (s === "u64") return "#xffffffffffffffff";
  if (s === "u65") return "(concat #b1 #xffffffffffffffff)";
  return "#xffffffffffffffffffffffffffffffff";
}

function u65ToSmt(u: U65, sort: SpecSort, hex128?: string): string {
  if (sort === "u8") return bv8(u.lo);
  if (sort === "u16") return bv16(u.lo);
  if (sort === "u32" || sort === "f32") return bv32(u.lo);
  if (sort === "u64" || sort === "f64") return bv64Hex(u.lo, u.hi);
  if (sort === "u128" || sort === "v128") {
    return "#x" + (hex128 !== undefined ? hex128 : "0000000000000000" + hexPad(u.hi >>> 0, 8) + hexPad(u.lo >>> 0, 8));
  }
  return "(concat " + (u.bit64 !== 0 ? "#b1" : "#b0") + " " + bv64Hex(u.lo, u.hi) + ")";
}

function sha256Text(s: string): string {
  return "sha256:" + createHash("sha256").update(s).digest("hex");
}

function sha256Bytes(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) buf[i] = bytes[i] as number;
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

export function wasmTypeToSym(vt: WasmValType, fpModel: WasmFpModel = "refuse"): WasmSymType | null {
  if (vt === "i32") return "i32";
  if (vt === "i64") return "i64";
  if (vt === "v128") return "v128";
  if ((fpModel === "opaque-bv" || fpModel === "ieee") && (vt === "f32" || vt === "f64")) return vt;
  return null;
}

function zeroOfType(t: WasmSymType): StackVal {
  if (t === "i32") return { type: "i32", expr: bv32(0) };
  if (t === "i64") return { type: "i64", expr: bv64Int(0) };
  if (t === "f32") return { type: "f32", expr: bv32(0) };
  if (t === "f64") return { type: "f64", expr: bv64Int(0) };
  return { type: "v128", expr: "(_ bv0 128)" };
}

function smtSortOfWasm(t: WasmSymType): string {
  if (t === "i32" || t === "f32") return "(_ BitVec 32)";
  if (t === "i64" || t === "f64") return "(_ BitVec 64)";
  return "(_ BitVec 128)";
}

function cloneState(st: WasmSymState): WasmSymState {
  return {
    loc: st.loc,
    locals: st.locals.slice(),
    ...(st.globals !== undefined ? { globals: new Map<number, StackVal>(st.globals) } : {}),
    stack: st.stack.slice(),
    frames: st.frames.slice(),
    mem: st.mem,
    path: st.path.slice(),
    extraDecls: st.extraDecls.slice(),
    extraAsserts: st.extraAsserts.slice(),
    trapChecks: st.trapChecks.slice(),
    rgObs: st.rgObs !== undefined ? st.rgObs.slice() : undefined,
    rgGuaranteeChecks: st.rgGuaranteeChecks !== undefined ? st.rgGuaranteeChecks.slice() : undefined,
    callPrecondChecks: st.callPrecondChecks !== undefined ? st.callPrecondChecks.slice() : undefined,
    visitedInsns: st.visitedInsns.slice(),
    takenArms: st.takenArms.slice(),
    armPrefixes: st.armPrefixes.slice(),
    selectArms: st.selectArms.slice(),
    approxArms: st.approxArms.slice(),
    branchTrace: st.branchTrace.slice(),
    selectConds: st.selectConds.slice(),
    relaxedChoices: st.relaxedChoices.slice(),
    sharedNanSyms: st.sharedNanSyms.slice(),
    initialMemLoads: st.initialMemLoads.slice(),
    overApproximated: st.overApproximated,
    exactSnapshot: st.exactSnapshot,
    returned: st.returned,
    ...(st.returnedValues !== undefined
      ? { returnedValues: st.returnedValues !== null ? st.returnedValues.slice() : null }
      : {}),
    nextFillId: st.nextFillId,
    termBudget: st.termBudget,
    termCache: new Map<string, string>(st.termCache),
  };
}

function loadMem(mem: string, addr: string, nb: number, isMemory64: boolean = false): string {
  const stepLit = (i: number): string => (isMemory64 ? bv64Int(i) : bv32(i));
  if (nb === 1) return "(select " + mem + " " + addr + ")";
  let out = "(select " + mem + " (bvadd " + addr + " " + stepLit(nb - 1) + "))";
  for (let i = nb - 2; i >= 0; i--) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + stepLit(i) + ")";
    out = "(concat " + out + " (select " + mem + " " + a + "))";
  }
  return out;
}

function storeMem(mem: string, addr: string, val: string, nb: number, isMemory64: boolean = false): string {
  const stepLit = (i: number): string => (isMemory64 ? bv64Int(i) : bv32(i));
  let cur = mem;
  for (let i = 0; i < nb; i++) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + stepLit(i) + ")";
    const b = nb === 1 ? val : "((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + val + ")";
    cur = "(store " + cur + " " + a + " " + b + ")";
  }
  return cur;
}

/**
 * Exact 65-bit unsigned byte count `(pagesHi * 2^32 + pagesLo) * 65536` with zero `BigInt`
 * and zero IEEE-754 precision loss. Per W3C WebAssembly Memory64 spec, max legal linear memory
 * size is `2^48` pages (`2^64` bytes -> `{ lo: 0, hi: 0, bit64: 1 }`). Returns `null` if above.
 */
export function wasmMemPagesToBytesU65(pagesLo: number, pagesHi: number): U65 | null {
  const lo32 = pagesLo >>> 0;
  const hi32 = pagesHi >>> 0;
  if (hi32 > 0x00010000 || (hi32 === 0x00010000 && lo32 !== 0)) return null;
  if (hi32 === 0x00010000 && lo32 === 0) {
    return { lo: 0, hi: 0, bit64: 1 };
  }
  const byteLo = (lo32 << 16) >>> 0;
  const byteHi = (((hi32 << 16) >>> 0) | (lo32 >>> 16)) >>> 0;
  return { lo: byteLo, hi: byteHi, bit64: 0 };
}

function memBytesBv64(memBytes: U65): string {
  return bv64Hex(memBytes.lo, memBytes.hi);
}

function memBytesBv65(memBytes: U65): string {
  if (memBytes.bit64 !== 0) {
    return "(concat #b1 " + bv64Hex(memBytes.lo, memBytes.hi) + ")";
  }
  return "((_ zero_extend 1) " + bv64Hex(memBytes.lo, memBytes.hi) + ")";
}

function memBytesBv66(memBytes: U65): string {
  if (memBytes.bit64 !== 0) {
    return "(concat #b01 " + bv64Hex(memBytes.lo, memBytes.hi) + ")";
  }
  return "((_ zero_extend 2) " + bv64Hex(memBytes.lo, memBytes.hi) + ")";
}

function boundsCheck33(addr32: string, immOff: number, width: number, memBytes: U65): string {
  // Security Review Finding 6: exact 64-bit unsigned non-overflow check:
  //   zero_ext32(addr32) + immOff + width <= memBytes.
  // Max possible sum is (2^32 - 1) + (2^32 - 1) + 16 < 2^34 << 2^64, so 64-bit addition never wraps.
  const sum = "(bvadd (bvadd ((_ zero_extend 32) " + addr32 + ") " + bv64Int(immOff) + ") " + bv64Int(width) + ")";
  return "(bvule " + sum + " " + memBytesBv64(memBytes) + ")";
}

function boundsCheck66(addr64: string, immOffLo: number, immOffHi: number, width: number, memBytes: U65): string {
  // Exact 66-bit unsigned non-overflow check for wasm64:
  //   zero_ext2(addr64) + zero_ext2(offset64) + width <= memBytes.
  // Max possible 3-term sum is (2^64 - 1) + (2^64 - 1) + 16 = 2^65 + 14 < 2^66 (zero wraparound).
  const off64 = bv64Hex(immOffLo, immOffHi);
  const sum = "(bvadd (bvadd ((_ zero_extend 2) " + addr64 + ") ((_ zero_extend 2) " + off64 + ")) " + bv66Int(width) + ")";
  return "(bvule " + sum + " " + memBytesBv66(memBytes) + ")";
}

function i8x16Splat(val32: string): string {
  const b = "((_ extract 7 0) " + val32 + ")";
  let acc = b;
  for (let i = 1; i < 16; i++) acc = "(concat " + b + " " + acc + ")";
  return acc;
}

function i8x16Cmp(a: string, b: string, kind: "eq" | "ne" | "lt_u" | "le_u" | "gt_u" | "ge_u"): string {
  const lanes: string[] = [];
  for (let i = 15; i >= 0; i--) {
    const la = "((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + a + ")";
    const lb = "((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + b + ")";
    let cond = "";
    if (kind === "eq") cond = "(= " + la + " " + lb + ")";
    else if (kind === "ne") cond = "(not (= " + la + " " + lb + "))";
    else if (kind === "lt_u") cond = "(bvult " + la + " " + lb + ")";
    else if (kind === "le_u") cond = "(bvule " + la + " " + lb + ")";
    else if (kind === "gt_u") cond = "(bvugt " + la + " " + lb + ")";
    else cond = "(bvuge " + la + " " + lb + ")";
    lanes.push("(ite " + cond + " #xff #x00)");
  }
  let acc = lanes[0] as string;
  for (let i = 1; i < 16; i++) acc = "(concat " + acc + " " + (lanes[i] as string) + ")";
  return acc;
}

function i8x16Bitmask(v: string): string {
  const bits: string[] = [];
  for (let i = 15; i >= 0; i--) {
    bits.push("((_ extract " + String(8 * i + 7) + " " + String(8 * i + 7) + ") " + v + ")");
  }
  let acc = bits[0] as string;
  for (let i = 1; i < 16; i++) acc = "(concat " + acc + " " + (bits[i] as string) + ")";
  return "((_ zero_extend 16) " + acc + ")";
}

function i8x16AllTrue(v: string): string {
  const parts: string[] = [];
  for (let i = 0; i < 16; i++) {
    parts.push("(not (= ((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + v + ") #x00))");
  }
  return "(ite (and " + parts.join(" ") + ") #x00000001 #x00000000)";
}

function i32Clz(x: string): string {
  let acc = bv32(32);
  for (let i = 0; i <= 31; i++) {
    acc = "(ite (= ((_ extract " + String(i) + " " + String(i) + ") " + x + ") #b1) " + bv32(31 - i) + " " + acc + ")";
  }
  return acc;
}

function i32Ctz(x: string): string {
  let acc = bv32(32);
  for (let i = 31; i >= 0; i--) {
    acc = "(ite (= ((_ extract " + String(i) + " " + String(i) + ") " + x + ") #b1) " + bv32(i) + " " + acc + ")";
  }
  return acc;
}

function i64Clz(x: string): string {
  let acc = bv64Int(64);
  for (let i = 0; i <= 63; i++) {
    acc = "(ite (= ((_ extract " + String(i) + " " + String(i) + ") " + x + ") #b1) " + bv64Int(63 - i) + " " + acc + ")";
  }
  return acc;
}

function i64Ctz(x: string): string {
  let acc = bv64Int(64);
  for (let i = 63; i >= 0; i--) {
    acc = "(ite (= ((_ extract " + String(i) + " " + String(i) + ") " + x + ") #b1) " + bv64Int(i) + " " + acc + ")";
  }
  return acc;
}

/**
 * Narrow-width balanced binary adder tree for exact `i32.popcnt` / `i64.popcnt` in QF_BV
 * (W3C Wasm 2.0 §4.3.2): widens by 1 bit per level (1 -> 2 -> 3 -> 4 -> 5 -> 6 [-> 7])
 * and zero-extends to 32/64 bits once at the root so bit-blasting stays minimal.
 */
function wasmPopcnt(st: WasmSymState, type: "i32" | "i64", xExpr: string, prefix: string): string | null {
  const x = shareWasmExpr(st, type, xExpr, prefix);
  if (x === null) return null;
  const w = type === "i32" ? 32 : 64;
  let terms: string[] = [];
  for (let i = 0; i < w; i++) {
    terms.push("((_ extract " + String(i) + " " + String(i) + ") " + x + ")");
  }
  let curBits = 1;
  while (terms.length > 1) {
    const nextBits = curBits + 1;
    const nextSort = "(_ BitVec " + String(nextBits) + ")";
    const next: string[] = [];
    for (let i = 0; i < terms.length; i += 2) {
      if (i + 1 < terms.length) {
        const aExt = "((_ zero_extend 1) " + (terms[i] as string) + ")";
        const bExt = "((_ zero_extend 1) " + (terms[i + 1] as string) + ")";
        const summed = shareBySort(st, nextSort, "(bvadd " + aExt + " " + bExt + ")", prefix);
        if (summed === null) return null;
        next.push(summed);
      } else {
        next.push("((_ zero_extend 1) " + (terms[i] as string) + ")");
      }
    }
    terms = next;
    curBits = nextBits;
  }
  const finalExpr = "((_ zero_extend " + String(w - curBits) + ") " + (terms[0] as string) + ")";
  return shareWasmExpr(st, type, finalExpr, prefix);
}

type WasmGlobalEntry = {
  readonly index: number;
  readonly symType: WasmSymType | null;
  readonly mutable: boolean;
  /** Exact constant value ONLY for immutable module-defined globals with constant init exprs. */
  readonly constVal: StackVal | null;
};

function evalConstGlobalInit(
  init: readonly WasmInsn[],
  prevGlobals: readonly WasmGlobalEntry[],
  fpModel: WasmFpModel,
): StackVal | null {
  const stack: StackVal[] = [];
  for (let i = 0; i < init.length; i++) {
    const ins = init[i] as WasmInsn;
    const m = ins.mnemonic;
    if (m === "end") break;
    if (m === "i32.const" && ins.imm.kind === "i32") {
      stack.push({ type: "i32", expr: bv32(ins.imm.value) });
    } else if (m === "i64.const" && ins.imm.kind === "i64") {
      stack.push({ type: "i64", expr: bv64Hex(ins.imm.lo, ins.imm.hi) });
    } else if (m === "f32.const" && ins.imm.kind === "f32" && (fpModel === "opaque-bv" || fpModel === "ieee")) {
      stack.push({ type: "f32", expr: bv32(ins.imm.bits) });
    } else if (m === "f64.const" && ins.imm.kind === "f64" && (fpModel === "opaque-bv" || fpModel === "ieee")) {
      stack.push({ type: "f64", expr: bv64Hex(ins.imm.lo, ins.imm.hi) });
    } else if (m === "v128.const" && ins.imm.kind === "v128") {
      const lanes: string[] = [];
      for (let k = 0; k < 16; k++) lanes.push(bv8(ins.imm.bytes[k] as number));
      stack.push({ type: "v128", expr: packLanes(lanes), lanes });
    } else if (m === "global.get" && ins.imm.kind === "u32") {
      const g = prevGlobals[ins.imm.value];
      if (g === undefined || g.mutable || g.constVal === null) return null;
      stack.push(g.constVal);
    } else if (m === "i32.add" || m === "i32.sub" || m === "i32.mul") {
      const b = stack.pop();
      const a = stack.pop();
      if (!a || !b || a.type !== "i32" || b.type !== "i32") return null;
      const op = m === "i32.add" ? "bvadd" : m === "i32.sub" ? "bvsub" : "bvmul";
      stack.push({ type: "i32", expr: "(" + op + " " + a.expr + " " + b.expr + ")" });
    } else if (m === "i64.add" || m === "i64.sub" || m === "i64.mul") {
      const b = stack.pop();
      const a = stack.pop();
      if (!a || !b || a.type !== "i64" || b.type !== "i64") return null;
      const op = m === "i64.add" ? "bvadd" : m === "i64.sub" ? "bvsub" : "bvmul";
      stack.push({ type: "i64", expr: "(" + op + " " + a.expr + " " + b.expr + ")" });
    } else {
      return null;
    }
  }
  return stack.length === 1 ? (stack[0] as StackVal) : null;
}

function resolveWasmGlobals(mod: WasmDecodedModule, fpModel: WasmFpModel): WasmGlobalEntry[] {
  const entries: WasmGlobalEntry[] = [];
  for (let i = 0; i < mod.imports.length; i++) {
    const im = mod.imports[i] as (typeof mod.imports)[number];
    if (im.desc.kind === "global") {
      entries.push({
        index: entries.length,
        symType: wasmTypeToSym(im.desc.globalType.valType, fpModel),
        mutable: im.desc.globalType.mutable,
        constVal: null,
      });
    }
  }
  for (let i = 0; i < mod.globals.length; i++) {
    const g = mod.globals[i] as (typeof mod.globals)[number];
    const symType = wasmTypeToSym(g.globalType.valType, fpModel);
    const constVal = !g.globalType.mutable && symType !== null ? evalConstGlobalInit(g.init, entries, fpModel) : null;
    entries.push({
      index: entries.length,
      symType,
      mutable: g.globalType.mutable,
      constVal: constVal !== null && constVal.type === symType ? constVal : null,
    });
  }
  return entries;
}

type CfgMap = {
  endOf: Map<number, number>;
  elseOf: Map<number, number>;
  endToStart: Map<number, number>;
  kindOf: Map<number, "block" | "loop" | "if">;
};

function buildCfgMap(insns: readonly WasmInsn[]): CfgMap | null {
  const endOf = new Map<number, number>();
  const elseOf = new Map<number, number>();
  const endToStart = new Map<number, number>();
  const kindOf = new Map<number, "block" | "loop" | "if">();
  const stack: { idx: number; kind: "func" | "block" | "loop" | "if" }[] = [{ idx: -1, kind: "func" }];

  for (let i = 0; i < insns.length; i++) {
    const m = (insns[i] as WasmInsn).mnemonic;
    if (m === "block" || m === "loop" || m === "if") {
      stack.push({ idx: i, kind: m });
      kindOf.set(i, m);
    } else if (m === "else") {
      if (stack.length === 0) return null;
      const top = stack[stack.length - 1] as { idx: number; kind: string };
      if (top.kind !== "if") return null;
      elseOf.set(top.idx, i);
    } else if (m === "end") {
      if (stack.length === 0) return null;
      const top = stack.pop() as { idx: number; kind: string };
      endOf.set(top.idx, i);
      endToStart.set(i, top.idx);
    }
  }
  return { endOf, elseOf, endToStart, kindOf };
}

function resolveBlockArity(
  ins: WasmInsn,
  modTypes: readonly WasmFuncType[],
): { ok: true; arity: number } | { ok: false; code: string; message: string } {
  if (ins.imm.kind !== "blocktype") return { ok: true, arity: 0 };
  const bt = ins.imm.blockType;
  if (bt.kind === "empty") return { ok: true, arity: 0 };
  if (bt.kind === "valtype") return { ok: true, arity: 1 };
  // Security Review Finding 5: resolve type-indexed block signatures from the module's type section
  // instead of silently treating them as zero-result (and refuse parameterized block types).
  const ft = modTypes[bt.typeIndex];
  if (ft === undefined) {
    return {
      ok: false,
      code: "prove-decode-failed",
      message: `block type index ${String(bt.typeIndex)} out of bounds (${String(modTypes.length)} types)`,
    };
  }
  if (ft.params.length > 0) {
    return {
      ok: false,
      code: "prove-unmodeled-insn",
      message: `type-indexed block signature with ${String(ft.params.length)} param(s) is unmodeled`,
    };
  }
  return { ok: true, arity: ft.results.length };
}

function applyBranch(st: WasmSymState, depth: number, funcResultCount: number): boolean {
  const targetFrameIdx = st.frames.length - 1 - depth;
  if (targetFrameIdx < 0) return false;
  const frame = st.frames[targetFrameIdx] as CtrlFrame;
  if (frame.kind === "func") {
    if (funcResultCount === 1) {
      if (st.stack.length < 1) return false;
      st.returned = st.stack[st.stack.length - 1] as StackVal;
    } else if (funcResultCount > 1) {
      if (st.stack.length < funcResultCount) return false;
      st.returnedValues = st.stack.slice(st.stack.length - funcResultCount);
      st.returned = st.returnedValues[0] as StackVal;
    }
    st.loc = { kind: "returned" };
    return true;
  }
  if (frame.kind === "loop") {
    st.stack = st.stack.slice(0, frame.stackHeight);
    st.frames = st.frames.slice(0, targetFrameIdx + 1);
    st.loc = { kind: "at", idx: frame.startIdx + 1 };
    return true;
  }
  // block or if: branch exits block to endIdx + 1, keeping `arity` top values
  const carried = frame.arity > 0 ? st.stack.slice(st.stack.length - frame.arity) : [];
  st.stack = st.stack.slice(0, frame.stackHeight).concat(carried);
  st.frames = st.frames.slice(0, targetFrameIdx);
  st.loc = { kind: "at", idx: frame.endIdx + 1 };
  return true;
}

type WasmStepResult =
  | { ok: true; next: WasmSymState[] }
  | { ok: false; code: string; message: string };

function lanesOf(v: StackVal): string[] {
  if (v.lanes !== undefined && v.lanes.length === 16) return v.lanes;
  if (v.lanes16 !== undefined && v.lanes16.length === 8) {
    const out: string[] = [];
    for (let i = 0; i < 8; i++) {
      const w = v.lanes16[i] as string;
      out.push("((_ extract 7 0) " + w + ")", "((_ extract 15 8) " + w + ")");
    }
    return out;
  }
  if (v.lanes32 !== undefined && v.lanes32.length === 4) {
    const out: string[] = [];
    for (let i = 0; i < 4; i++) {
      const w = v.lanes32[i] as string;
      out.push(
        "((_ extract 7 0) " + w + ")",
        "((_ extract 15 8) " + w + ")",
        "((_ extract 23 16) " + w + ")",
        "((_ extract 31 24) " + w + ")",
      );
    }
    return out;
  }
  const out: string[] = [];
  for (let i = 0; i < 16; i++) {
    out.push("((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + v.expr + ")");
  }
  return out;
}

function lanes16Of(v: StackVal): string[] {
  if (v.lanes16 !== undefined && v.lanes16.length === 8) return v.lanes16;
  const la = lanesOf(v);
  const out: string[] = [];
  for (let i = 0; i < 8; i++) {
    out.push("(concat " + (la[2 * i + 1] as string) + " " + (la[2 * i] as string) + ")");
  }
  return out;
}

function lanes32Of(v: StackVal): string[] {
  if (v.lanes32 !== undefined && v.lanes32.length === 4) return v.lanes32;
  const la = lanesOf(v);
  const out: string[] = [];
  for (let i = 0; i < 4; i++) {
    const k = i * 4;
    out.push("(concat " + (la[k + 3] as string) + " (concat " + (la[k + 2] as string) + " (concat " + (la[k + 1] as string) + " " + (la[k] as string) + ")))");
  }
  return out;
}

function makeV128FromLanes16(lanes16: string[]): StackVal {
  return { type: "v128", expr: "", lanes16 };
}

function makeV128FromLanes32(lanes32: string[]): StackVal {
  return { type: "v128", expr: "", lanes32 };
}

function packLanes(lanes: readonly string[]): string {
  let acc = lanes[15] as string;
  for (let i = 14; i >= 0; i--) acc = "(concat " + acc + " " + (lanes[i] as string) + ")";
  return acc;
}

/** Materializes any `v128` StackVal (eager 128-bit BV or lazy lane arrays) into a 128-bit SMT BV expression. */
function v128BvExpr(v: StackVal): string {
  if (v.expr.length > 0) return v.expr;
  if (v.lanes32 !== undefined && v.lanes32.length === 4) {
    return (
      "(concat " +
      (v.lanes32[3] as string) +
      " (concat " +
      (v.lanes32[2] as string) +
      " (concat " +
      (v.lanes32[1] as string) +
      " " +
      (v.lanes32[0] as string) +
      ")))"
    );
  }
  if (v.lanes16 !== undefined && v.lanes16.length === 8) {
    let acc = v.lanes16[7] as string;
    for (let i = 6; i >= 0; i--) acc = "(concat " + acc + " " + (v.lanes16[i] as string) + ")";
    return acc;
  }
  return packLanes(lanesOf(v));
}

function loadLanesN(
  mem: string,
  base: string,
  immOffLo: number,
  immOffHi: number,
  count: number,
  isMemory64: boolean,
): string[] {
  const out: string[] = [];
  if (!isMemory64) {
    // Keep 64B-aligned base constant separated from low byte delta so `(bvadd base delta)`
    // matches spec `(bvadd base qv_j)` directly in Z3 E-matching.
    const pageBase = (immOffLo & ~0x3f) >>> 0;
    const subOff = immOffLo & 0x3f;
    for (let i = 0; i < count; i++) {
      const delta = (subOff + i) >>> 0;
      const idx = delta === 0 ? base : "(bvadd " + base + " " + bv32(delta) + ")";
      const a = pageBase === 0 ? idx : "(bvadd " + bv32(pageBase) + " " + idx + ")";
      out.push("(select " + mem + " " + a + ")");
    }
    return out;
  }
  if ((immOffHi >>> 0) === 0) {
    const pageBase = (immOffLo & ~0x3f) >>> 0;
    const subOff = immOffLo & 0x3f;
    for (let i = 0; i < count; i++) {
      const delta = (subOff + i) >>> 0;
      const idx = delta === 0 ? base : "(bvadd " + base + " " + bv64Int(delta) + ")";
      const a = pageBase === 0 ? idx : "(bvadd " + bv64Int(pageBase) + " " + idx + ")";
      out.push("(select " + mem + " " + a + ")");
    }
    return out;
  }
  const baseWithOff = "(bvadd " + base + " " + bv64Hex(immOffLo, immOffHi) + ")";
  for (let i = 0; i < count; i++) {
    const a = i === 0 ? baseWithOff : "(bvadd " + baseWithOff + " " + bv64Int(i) + ")";
    out.push("(select " + mem + " " + a + ")");
  }
  return out;
}

function storeLanesN(
  mem: string,
  base: string,
  immOffLo: number,
  immOffHi: number,
  byteExprs: readonly string[],
  isMemory64: boolean,
): string {
  const addr = isMemory64
    ? (immOffLo === 0 && immOffHi === 0 ? base : "(bvadd " + base + " " + bv64Hex(immOffLo, immOffHi) + ")")
    : (immOffLo === 0 ? base : "(bvadd " + base + " " + bv32(immOffLo) + ")");
  let cur = mem;
  for (let i = 0; i < byteExprs.length; i++) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + (isMemory64 ? bv64Int(i) : bv32(i)) + ")";
    cur = "(store " + cur + " " + a + " " + (byteExprs[i] as string) + ")";
  }
  return cur;
}

function loadLanes16(
  mem: string,
  base: string,
  immOffLo: number,
  immOffHi: number = 0,
  isMemory64: boolean = false,
): string[] {
  return loadLanesN(mem, base, immOffLo, immOffHi, 16, isMemory64);
}

function makeV128FromLanes(lanes: string[], boolLanes?: string[]): StackVal {
  return boolLanes !== undefined ? { type: "v128", expr: "", lanes, boolLanes } : { type: "v128", expr: "", lanes };
}

export type WasmThreadsBlockingContext = "main" | "worker";
export type WasmThreadsConcurrencyModel =
  | "single-thread-atomics"
  | "interference-havoc"
  | "disjoint-regions"
  | "rely-guarantee";
export type WasmThreadsProveOptions = {
  blockingContext?: WasmThreadsBlockingContext;
  concurrencyModel?: WasmThreadsConcurrencyModel;
  fpModel?: WasmFpModel;
  features?: Partial<WasmFeatureSet> | null;
  ownership?: WasmOwnershipSpec | null;
  ownershipSha256?: string | null;
  relyGuarantee?: WasmRelyGuaranteeSpec | null;
  relyGuaranteeSha256?: string | null;
};

function freshOpaqueBv(s: WasmSymState, prefix: string, sort: string): string | null {
  const sym = prefix + "_fp_" + String(s.nextFillId);
  s.nextFillId += 1;
  const decl = "(declare-const " + sym + " " + sort + ")";
  if (!chargeWasmChars(s.termBudget, decl.length)) return null;
  s.extraDecls.push(decl);
  return sym;
}

function freshRelaxedChoice(
  s: WasmSymState,
  prefix: string,
  mnemonic: string,
  imageOffset: number,
  insnIndex: number,
  role: RelaxedChoiceRole,
): string | null {
  const sym = prefix + "_rchoice_" + String(s.nextFillId);
  s.nextFillId += 1;
  const decl = "(declare-const " + sym + " Bool)";
  if (!chargeWasmChars(s.termBudget, decl.length)) return null;
  const declIndex = s.extraDecls.length;
  s.extraDecls.push(decl);
  s.relaxedChoices.push({
    symbol: sym,
    mnemonic,
    image_offset: imageOffset,
    insn_index: insnIndex,
    role,
    declIndex,
  });
  return sym;
}

const MAX_RECORDED_INITIAL_MEM_LOADS = 16;

function recordInitialMemLoad(
  s: WasmSymState,
  addrExpr: string,
  bytes: number,
  valExpr: string,
  isMemory64: boolean,
): void {
  if (s.mem !== "w0_mem") return;
  if (s.initialMemLoads.length >= MAX_RECORDED_INITIAL_MEM_LOADS) return;
  s.initialMemLoads.push({
    addrExpr,
    addrSort: isMemory64 ? "(_ BitVec 64)" : "(_ BitVec 32)",
    bytes,
    valExpr,
    valSort: "(_ BitVec " + String(bytes * 8) + ")",
  });
}

function makeOpaqueV128(s: WasmSymState, prefix: string): StackVal | null {
  const sym = freshOpaqueBv(s, prefix, "(_ BitVec 128)");
  if (sym === null) return null;
  const lanes: string[] = [];
  for (let i = 0; i < 16; i++) {
    lanes.push("((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + sym + ")");
  }
  return { type: "v128", expr: sym, lanes };
}

function havocMem(s: WasmSymState, prefix: string, isMemory64: boolean): string | null {
  const sym = prefix + "_mhavoc_" + String(s.nextFillId);
  s.nextFillId += 1;
  const addrSort = isMemory64 ? "(_ BitVec 64)" : "(_ BitVec 32)";
  const decl = "(declare-const " + sym + " (Array " + addrSort + " (_ BitVec 8)))";
  if (!chargeWasmChars(s.termBudget, decl.length)) return null;
  s.extraDecls.push(decl);
  s.mem = sym;
  return sym;
}

function isNonNegativeWaitTimeout(expr: string, extraAsserts: readonly string[] = [], depth: number = 0): boolean {
  // Concrete 64-bit hex literal with MSB bit 63 === 0 (`#x0...` .. `#x7...`)
  if (expr.length === 18 && expr.startsWith("#x")) {
    const first = expr.charCodeAt(2);
    return first >= 0x30 && first <= 0x37; // '0'..'7'
  }
  // Zero-extended narrower bitvector (`zero_extend 32`, `48`, `56`) is strictly in [0, 2^32 - 1] < 2^63.
  if (
    expr.startsWith("((_ zero_extend 32) ") ||
    expr.startsWith("((_ zero_extend 48) ") ||
    expr.startsWith("((_ zero_extend 56) ")
  ) {
    return true;
  }
  // Follow SSA hash-cons definitions `(= <sym> <rhs>)` recorded in `s.extraAsserts`!
  if (depth < 4 && expr.length > 0 && expr.indexOf("(") < 0 && !expr.startsWith("#")) {
    const prefix = "(= " + expr + " ";
    for (let i = extraAsserts.length - 1; i >= 0; i--) {
      const a = extraAsserts[i] as string;
      if (a.startsWith(prefix) && a.endsWith(")")) {
        const rhs = a.slice(prefix.length, a.length - 1);
        if (isNonNegativeWaitTimeout(rhs, extraAsserts, depth + 1)) return true;
        return false;
      }
    }
  }
  return false;
}

function exprReadsMemory(expr: SpecExpr): boolean {
  switch (expr.op) {
    case "load":
    case "fold_at":
    case "mem_unchanged_all":
    case "frame_outside":
    case "frame_outside_many":
      return true;
    case "bin":
    case "cmp":
      return exprReadsMemory(expr.a) || exprReadsMemory(expr.b);
    case "bitnot":
    case "zext":
    case "sext":
    case "trunc":
    case "not":
      return exprReadsMemory(expr.x);
    case "and":
    case "or": {
      for (let i = 0; i < expr.args.length; i++) {
        if (exprReadsMemory(expr.args[i] as SpecExpr)) return true;
      }
      return false;
    }
    case "ite":
      return exprReadsMemory(expr.cond) || exprReadsMemory(expr.thenExpr) || exprReadsMemory(expr.elseExpr);
    case "quant":
      return exprReadsMemory(expr.lo) || exprReadsMemory(expr.hi) || exprReadsMemory(expr.body);
    case "vec_broadcast_eq":
      return exprReadsMemory(expr.value);
    case "param":
    case "result":
    case "var":
    case "let":
    case "acc":
    case "elem":
    case "elem2":
    case "idx":
    case "lit":
    case "reg":
    case "entry_reg":
    case "flag":
    case "vec_eq":
    case "vec_lane":
    case "vec_lane_sum":
      return false;
    case "fp_bin":
    case "fp_cmp":
      return exprReadsMemory(expr.a) || exprReadsMemory(expr.b);
    case "fp_fma":
      return exprReadsMemory(expr.a) || exprReadsMemory(expr.b) || exprReadsMemory(expr.c);
    case "fp_un":
    case "fp_pred":
    case "fp_cast":
    case "vec4f_lane":
    case "vec2d_lane":
      return exprReadsMemory(expr.x);
  }
}

function findSharedMemClauseViolation(spec: RoutineSpec, hints: ProofHints | null): string | null {
  if (spec.folds.length > 0) {
    return `spec.folds['${(spec.folds[0] as { name: string }).name}'] reads linear memory, which is disallowed under interference-havoc`;
  }
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i] as { name: string; expr: SpecExpr };
    if (exprReadsMemory(l.expr)) {
      return `spec.lets['${l.name}'] reads linear memory, which is disallowed under interference-havoc`;
    }
  }
  for (let i = 0; i < spec.requires.length; i++) {
    if (exprReadsMemory(spec.requires[i] as SpecExpr)) {
      return `spec.requires[${String(i)}] reads linear memory, which is disallowed under interference-havoc`;
    }
  }
  for (let i = 0; i < spec.ensures.length; i++) {
    if (exprReadsMemory(spec.ensures[i] as SpecExpr)) {
      return `spec.ensures[${String(i)}] reads linear memory, which is disallowed under interference-havoc`;
    }
  }
  if (spec.secrets !== undefined && spec.secrets !== null && spec.secrets.erase.memory.length > 0) {
    return "spec.secrets.erase.memory is disallowed under interference-havoc";
  }
  if (hints !== null) {
    if (hints.retExprs !== undefined) {
      for (let i = 0; i < hints.retExprs.length; i++) {
        const re = hints.retExprs[i] as { result: string; expr: SpecExpr };
        if (exprReadsMemory(re.expr)) {
          return `hints.ret_exprs['${re.result}'] reads linear memory, which is disallowed under interference-havoc`;
        }
      }
    }
    for (let i = 0; i < hints.invariants.length; i++) {
      const inv = hints.invariants[i] as HintInvariant;
      if (exprReadsMemory(inv.expr)) {
        return `hints.invariants[${String(i)}].expr reads linear memory, which is disallowed under interference-havoc`;
      }
      if (inv.ranking !== null && exprReadsMemory(inv.ranking)) {
        return `hints.invariants[${String(i)}].ranking reads linear memory, which is disallowed under interference-havoc`;
      }
    }
  }
  return null;
}

function stepWasmInsn(
  st: WasmSymState,
  curIdx: number,
  insns: readonly WasmInsn[],
  cfg: CfgMap,
  memBytes: U65,
  funcResultCount: number,
  modTypes: readonly WasmFuncType[],
  prefix: string,
  isMemory64: boolean = false,
  allowThreads: boolean = false,
  interferenceHavoc: boolean = false,
  blockingContext: WasmThreadsBlockingContext = "main",
  mem0IsShared: boolean = false,
  fpModel: WasmFpModel = "refuse",
  conditionalMode: boolean = false,
  relyGuarantee: WasmRelyGuaranteeSpec | null = null,
  wasmCallees: ReadonlyMap<number, WasmCalleeSummaryHint> | null = null,
  modGlobals: readonly WasmGlobalEntry[] = [],
  rgResolvedEnv: WasmRgResolvedEnv | null = null,
): WasmStepResult {
  const ins = insns[curIdx] as WasmInsn;
  const m = ins.mnemonic;

  if (m === "nop") {
    const s = cloneState(st);
    s.loc = { kind: "at", idx: curIdx + 1 };
    return { ok: true, next: [s] };
  }

  if (m === "unreachable") {
    const s = cloneState(st);
    s.loc = { kind: "trapped" };
    return { ok: true, next: [s] };
  }

  if (m === "block" || m === "loop") {
    const endIdx = cfg.endOf.get(curIdx);
    if (endIdx === undefined) return { ok: false, code: "prove-decode-failed", message: `unmatched ${m} at idx ${String(curIdx)}` };
    const ar = resolveBlockArity(ins, modTypes);
    if (!ar.ok) return ar;
    const s = cloneState(st);
    s.frames.push({ kind: m, startIdx: curIdx, elseIdx: -1, endIdx, stackHeight: s.stack.length, arity: ar.arity });
    s.loc = { kind: "at", idx: curIdx + 1 };
    return { ok: true, next: [s] };
  }

  if (m === "if") {
    const endIdx = cfg.endOf.get(curIdx);
    if (endIdx === undefined || st.stack.length < 1) return { ok: false, code: "prove-decode-failed", message: `malformed if at idx ${String(curIdx)}` };
    const elseIdx = cfg.elseOf.get(curIdx) ?? -1;
    const cond = st.stack[st.stack.length - 1] as StackVal;
    const baseStack = st.stack.slice(0, st.stack.length - 1);
    const ar = resolveBlockArity(ins, modTypes);
    if (!ar.ok) return ar;
    const arity = ar.arity;

    // True branch: cond != 0
    const t = cloneState(st);
    t.stack = baseStack.slice();
    t.branchTrace.push({ image_offset: ins.offset, insn_index: curIdx, mnemonic: "if", arm: 1, declCount: t.extraDecls.length });
    t.path.push("(not (= " + cond.expr + " " + bv32(0) + "))");
    if (!t.overApproximated) {
      t.takenArms.push({ image_offset: ins.offset, arm: 1 });
      t.armPrefixes.push({
        image_offset: ins.offset,
        arm: 1,
        declCount: t.extraDecls.length,
        assertCount: t.extraAsserts.length,
        pathSnapshot: t.path.slice(),
      });
    } else {
      t.approxArms.push({ image_offset: ins.offset, arm: 1 });
    }
    t.frames.push({ kind: "if", startIdx: curIdx, elseIdx, endIdx, stackHeight: baseStack.length, arity });
    t.loc = { kind: "at", idx: curIdx + 1 };

    // False branch: cond == 0
    const f = cloneState(st);
    f.stack = baseStack.slice();
    f.branchTrace.push({ image_offset: ins.offset, insn_index: curIdx, mnemonic: "if", arm: 0, declCount: f.extraDecls.length });
    f.path.push("(= " + cond.expr + " " + bv32(0) + ")");
    if (!f.overApproximated) {
      f.takenArms.push({ image_offset: ins.offset, arm: 0 });
      f.armPrefixes.push({
        image_offset: ins.offset,
        arm: 0,
        declCount: f.extraDecls.length,
        assertCount: f.extraAsserts.length,
        pathSnapshot: f.path.slice(),
      });
    } else {
      f.approxArms.push({ image_offset: ins.offset, arm: 0 });
    }
    if (elseIdx >= 0) {
      f.frames.push({ kind: "if", startIdx: curIdx, elseIdx, endIdx, stackHeight: baseStack.length, arity });
      f.loc = { kind: "at", idx: elseIdx + 1 };
    } else {
      f.loc = { kind: "at", idx: endIdx + 1 };
    }
    return { ok: true, next: [t, f] };
  }

  if (m === "else") {
    const s = cloneState(st);
    const frame = s.frames.pop();
    if (frame === undefined) return { ok: false, code: "prove-decode-failed", message: "unexpected else" };
    s.loc = { kind: "at", idx: frame.endIdx + 1 };
    return { ok: true, next: [s] };
  }

  if (m === "end") {
    const s = cloneState(st);
    const frame = s.frames.pop();
    if (frame === undefined || frame.kind === "func") {
      if (funcResultCount === 1 && s.stack.length >= 1) {
        s.returned = s.stack[s.stack.length - 1] as StackVal;
      } else if (funcResultCount > 1) {
        if (s.stack.length < funcResultCount) {
          return { ok: false, code: "prove-decode-failed", message: "function end with insufficient stack values" };
        }
        s.returnedValues = s.stack.slice(s.stack.length - funcResultCount);
        s.returned = s.returnedValues[0] as StackVal;
      }
      s.loc = { kind: "returned" };
      return { ok: true, next: [s] };
    }
    s.loc = { kind: "at", idx: curIdx + 1 };
    return { ok: true, next: [s] };
  }

  if (m === "return") {
    const s = cloneState(st);
    if (funcResultCount === 1) {
      if (s.stack.length < 1) return { ok: false, code: "prove-decode-failed", message: "return with empty stack" };
      s.returned = s.stack[s.stack.length - 1] as StackVal;
    } else if (funcResultCount > 1) {
      if (s.stack.length < funcResultCount) {
        return { ok: false, code: "prove-decode-failed", message: "return with insufficient stack values" };
      }
      s.returnedValues = s.stack.slice(s.stack.length - funcResultCount);
      s.returned = s.returnedValues[0] as StackVal;
    }
    s.loc = { kind: "returned" };
    return { ok: true, next: [s] };
  }

  if (m === "br") {
    if (ins.imm.kind !== "u32") return { ok: false, code: "prove-decode-failed", message: "br missing depth" };
    const s = cloneState(st);
    if (!applyBranch(s, ins.imm.value, funcResultCount)) return { ok: false, code: "prove-decode-failed", message: "invalid br depth" };
    return { ok: true, next: [s] };
  }

  if (m === "br_if") {
    if (ins.imm.kind !== "u32" || st.stack.length < 1) return { ok: false, code: "prove-decode-failed", message: "br_if malformed" };
    const cond = st.stack[st.stack.length - 1] as StackVal;
    const baseStack = st.stack.slice(0, st.stack.length - 1);
    const t = cloneState(st);
    t.stack = baseStack.slice();
    t.branchTrace.push({ image_offset: ins.offset, insn_index: curIdx, mnemonic: "br_if", arm: 1, declCount: t.extraDecls.length });
    t.path.push("(not (= " + cond.expr + " " + bv32(0) + "))");
    if (!t.overApproximated) {
      t.takenArms.push({ image_offset: ins.offset, arm: 1 });
      t.armPrefixes.push({
        image_offset: ins.offset,
        arm: 1,
        declCount: t.extraDecls.length,
        assertCount: t.extraAsserts.length,
        pathSnapshot: t.path.slice(),
      });
    } else {
      t.approxArms.push({ image_offset: ins.offset, arm: 1 });
    }
    if (!applyBranch(t, ins.imm.value, funcResultCount)) return { ok: false, code: "prove-decode-failed", message: "invalid br_if depth" };
    const f = cloneState(st);
    f.stack = baseStack.slice();
    f.branchTrace.push({ image_offset: ins.offset, insn_index: curIdx, mnemonic: "br_if", arm: 0, declCount: f.extraDecls.length });
    f.path.push("(= " + cond.expr + " " + bv32(0) + ")");
    if (!f.overApproximated) {
      f.takenArms.push({ image_offset: ins.offset, arm: 0 });
      f.armPrefixes.push({
        image_offset: ins.offset,
        arm: 0,
        declCount: f.extraDecls.length,
        assertCount: f.extraAsserts.length,
        pathSnapshot: f.path.slice(),
      });
    } else {
      f.approxArms.push({ image_offset: ins.offset, arm: 0 });
    }
    f.loc = { kind: "at", idx: curIdx + 1 };
    return { ok: true, next: [t, f] };
  }

  if (m === "br_table") {
    if (ins.imm.kind !== "br_table" || st.stack.length < 1) {
      return { ok: false, code: "prove-decode-failed", message: "br_table malformed" };
    }
    const idxVal = st.stack[st.stack.length - 1] as StackVal;
    const baseStack = st.stack.slice(0, st.stack.length - 1);
    const targets = ins.imm.targets;
    const defaultTarget = ins.imm.defaultTarget;
    if (targets.length + 1 > MAX_PATH_STATES) {
      return {
        ok: false,
        code: "prove-path-limit",
        message: `br_table arm count (${String(targets.length + 1)}) exceeds path limit of ${String(MAX_PATH_STATES)}`,
      };
    }
    const nextStates: WasmSymState[] = [];
    for (let arm = 0; arm <= targets.length; arm++) {
      const depth = arm < targets.length ? (targets[arm] as number) : defaultTarget;
      const armSt = cloneState(st);
      armSt.stack = baseStack.slice();
      armSt.branchTrace.push({
        image_offset: ins.offset,
        insn_index: curIdx,
        mnemonic: "br_table",
        arm,
        declCount: armSt.extraDecls.length,
      });
      if (arm < targets.length) {
        armSt.path.push("(= " + idxVal.expr + " " + bv32(arm) + ")");
      } else if (targets.length > 0) {
        armSt.path.push("(bvuge " + idxVal.expr + " " + bv32(targets.length) + ")");
      }
      if (!armSt.overApproximated) {
        armSt.takenArms.push({ image_offset: ins.offset, arm });
        armSt.armPrefixes.push({
          image_offset: ins.offset,
          arm,
          declCount: armSt.extraDecls.length,
          assertCount: armSt.extraAsserts.length,
          pathSnapshot: armSt.path.slice(),
        });
      } else {
        armSt.approxArms.push({ image_offset: ins.offset, arm });
      }
      if (!applyBranch(armSt, depth, funcResultCount)) {
        return { ok: false, code: "prove-decode-failed", message: `invalid br_table depth ${String(depth)}` };
      }
      nextStates.push(armSt);
    }
    return { ok: true, next: nextStates };
  }

  const s = cloneState(st);
  s.loc = { kind: "at", idx: curIdx + 1 };

  if (m === "drop") { s.stack.pop(); return { ok: true, next: [s] }; }
  if (m === "select") {
    const c = s.stack.pop(); const v2 = s.stack.pop(); const v1 = s.stack.pop();
    if (!c || !v1 || !v2) return { ok: false, code: "prove-decode-failed", message: "select underflow" };
    const elseCond = "(= " + c.expr + " " + bv32(0) + ")";
    const cond = "(not " + elseCond + ")";
    s.selectConds.push({
      image_offset: ins.offset,
      insn_index: curIdx,
      condExpr: cond,
      declCount: s.extraDecls.length,
    });
    if (!s.overApproximated) {
      s.selectArms.push({
        image_offset: ins.offset,
        arm: 0,
        cond: elseCond,
        declCount: s.extraDecls.length,
        assertCount: s.extraAsserts.length,
        pathSnapshot: s.path.slice(),
      });
      s.selectArms.push({
        image_offset: ins.offset,
        arm: 1,
        cond,
        declCount: s.extraDecls.length,
        assertCount: s.extraAsserts.length,
        pathSnapshot: s.path.slice(),
      });
    } else {
      s.approxArms.push({ image_offset: ins.offset, arm: 0 });
      s.approxArms.push({ image_offset: ins.offset, arm: 1 });
    }
    if (v1.type === "v128" || v2.type === "v128") {
      const l1 = lanesOf(v1);
      const l2 = lanesOf(v2);
      const selLanes: string[] = [];
      for (let i = 0; i < 16; i++) {
        selLanes.push("(ite " + cond + " " + (l1[i] as string) + " " + (l2[i] as string) + ")");
      }
      s.stack.push(makeV128FromLanes(selLanes));
      return { ok: true, next: [s] };
    }
    s.stack.push({ type: v1.type, expr: "(ite " + cond + " " + v1.expr + " " + v2.expr + ")" });
    return { ok: true, next: [s] };
  }

  if (m === "local.get" && ins.imm.kind === "u32") {
    const v = s.locals[ins.imm.value];
    if (v === undefined) return { ok: false, code: "prove-decode-failed", message: `local.get out of range ${String(ins.imm.value)}` };
    s.stack.push(v);
    return { ok: true, next: [s] };
  }
  if ((m === "local.set" || m === "local.tee") && ins.imm.kind === "u32") {
    const v = s.stack.pop();
    if (!v || ins.imm.value >= s.locals.length) return { ok: false, code: "prove-decode-failed", message: `${m} error` };
    s.locals[ins.imm.value] = v;
    if (m === "local.tee") s.stack.push(v);
    return { ok: true, next: [s] };
  }

  if (m === "global.get" && ins.imm.kind === "u32") {
    const g = modGlobals[ins.imm.value];
    if (g === undefined) {
      return { ok: false, code: "prove-decode-failed", message: `global.get out of range ${String(ins.imm.value)}` };
    }
    if (g.symType === null) {
      return { ok: false, code: "prove-unmodeled-insn", message: `global.get ${String(ins.imm.value)} references unmodeled global value type` };
    }
    if (g.constVal !== null) {
      s.stack.push(g.constVal);
      return { ok: true, next: [s] };
    }
    const gv = s.globals !== undefined ? s.globals.get(ins.imm.value) : undefined;
    if (gv === undefined) {
      return { ok: false, code: "prove-unmodeled-insn", message: `global.get ${String(ins.imm.value)} has no symbolic binding` };
    }
    s.stack.push(gv);
    return { ok: true, next: [s] };
  }

  if (m === "i32.const" && ins.imm.kind === "i32") {
    s.stack.push({ type: "i32", expr: bv32(ins.imm.value) });
    return { ok: true, next: [s] };
  }
  if (m === "i64.const" && ins.imm.kind === "i64") {
    s.stack.push({ type: "i64", expr: bv64Hex(ins.imm.lo, ins.imm.hi) });
    return { ok: true, next: [s] };
  }
  if (m === "v128.const" && ins.imm.kind === "v128") {
    const lanes: string[] = [];
    for (let i = 0; i < 16; i++) lanes.push(bv8(ins.imm.bytes[i] as number));
    s.stack.push({ type: "v128", expr: packLanes(lanes), lanes });
    return { ok: true, next: [s] };
  }

  // Fail closed on multi-memory index != 0 until SMT models separate linear memory arrays.
  if (
    ((ins.imm.kind === "memarg" || ins.imm.kind === "memarg_lane" || ins.imm.kind === "mem_zero" || ins.imm.kind === "mem_init") &&
      ins.imm.memIdx !== 0) ||
    (ins.imm.kind === "mem_copy" && (ins.imm.dstMemIdx !== 0 || ins.imm.srcMemIdx !== 0))
  ) {
    return {
      ok: false,
      code: "prove-unsupported-insn",
      message: `${m} targets non-zero memory index, which is not yet modeled in wasm SMT prover`,
    };
  }

  // Memory loads
  if (
    (m === "i32.load" || m === "i32.load8_u" || m === "i32.load8_s" || m === "i32.load16_u" || m === "i32.load16_s" ||
      m === "i64.load" || m === "i64.load8_u" || m === "i64.load8_s" || m === "i64.load16_u" || m === "i64.load16_s" ||
      m === "i64.load32_u" || m === "i64.load32_s" || m === "v128.load") &&
    ins.imm.kind === "memarg"
  ) {
    const base = s.stack.pop();
    if (!base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const nb =
      m === "i32.load8_u" || m === "i32.load8_s" || m === "i64.load8_u" || m === "i64.load8_s" ? 1 :
      m === "i32.load16_u" || m === "i32.load16_s" || m === "i64.load16_u" || m === "i64.load16_s" ? 2 :
      m === "i32.load" || m === "i64.load32_u" || m === "i64.load32_s" ? 4 :
      m === "i64.load" ? 8 : 16;
    if (isMemory64) {
      s.trapChecks.push(boundsCheck66(base.expr, ins.imm.offset, ins.imm.offsetHi, nb, memBytes));
    } else {
      s.trapChecks.push(boundsCheck33(base.expr, ins.imm.offset, nb, memBytes));
    }
    const addr = isMemory64
      ? (ins.imm.offset === 0 && ins.imm.offsetHi === 0 ? base.expr : "(bvadd " + base.expr + " " + bv64Hex(ins.imm.offset, ins.imm.offsetHi) + ")")
      : (ins.imm.offset === 0 ? base.expr : "(bvadd " + base.expr + " " + bv32(ins.imm.offset) + ")");
    if (interferenceHavoc) {
      if (havocMem(s, prefix, isMemory64) === null) {
        return { ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
      }
    }
    if (m === "v128.load") {
      const lanes = loadLanes16(s.mem, base.expr, ins.imm.offset, ins.imm.offsetHi, isMemory64);
      recordInitialMemLoad(s, addr, 16, packBytesLeCompact(lanes, 0, 16), isMemory64);
      s.stack.push(makeV128FromLanes(lanes));
      return { ok: true, next: [s] };
    }
    const raw = loadMem(s.mem, addr, nb, isMemory64);
    recordInitialMemLoad(s, addr, nb, raw, isMemory64);
    if (m === "i32.load") s.stack.push({ type: "i32", expr: raw });
    else if (m === "i32.load8_u") s.stack.push({ type: "i32", expr: "((_ zero_extend 24) " + raw + ")" });
    else if (m === "i32.load8_s") s.stack.push({ type: "i32", expr: "((_ sign_extend 24) " + raw + ")" });
    else if (m === "i32.load16_u") s.stack.push({ type: "i32", expr: "((_ zero_extend 16) " + raw + ")" });
    else if (m === "i32.load16_s") s.stack.push({ type: "i32", expr: "((_ sign_extend 16) " + raw + ")" });
    else if (m === "i64.load8_u") s.stack.push({ type: "i64", expr: "((_ zero_extend 56) " + raw + ")" });
    else if (m === "i64.load8_s") s.stack.push({ type: "i64", expr: "((_ sign_extend 56) " + raw + ")" });
    else if (m === "i64.load16_u") s.stack.push({ type: "i64", expr: "((_ zero_extend 48) " + raw + ")" });
    else if (m === "i64.load16_s") s.stack.push({ type: "i64", expr: "((_ sign_extend 48) " + raw + ")" });
    else if (m === "i64.load32_u") s.stack.push({ type: "i64", expr: "((_ zero_extend 32) " + raw + ")" });
    else if (m === "i64.load32_s") s.stack.push({ type: "i64", expr: "((_ sign_extend 32) " + raw + ")" });
    else s.stack.push({ type: "i64", expr: raw });
    return { ok: true, next: [s] };
  }

  // Memory stores
  if (
    (m === "i32.store" || m === "i32.store8" || m === "i32.store16" ||
      m === "i64.store" || m === "i64.store8" || m === "i64.store16" || m === "i64.store32" ||
      m === "v128.store") &&
    ins.imm.kind === "memarg"
  ) {
    const val = s.stack.pop(); const base = s.stack.pop();
    if (!val || !base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const nb =
      m === "i32.store8" || m === "i64.store8" ? 1 :
      m === "i32.store16" || m === "i64.store16" ? 2 :
      m === "i32.store" || m === "i64.store32" ? 4 :
      m === "i64.store" ? 8 : 16;
    if (isMemory64) {
      s.trapChecks.push(boundsCheck66(base.expr, ins.imm.offset, ins.imm.offsetHi, nb, memBytes));
    } else {
      s.trapChecks.push(boundsCheck33(base.expr, ins.imm.offset, nb, memBytes));
    }
    const addr = isMemory64
      ? (ins.imm.offset === 0 && ins.imm.offsetHi === 0 ? base.expr : "(bvadd " + base.expr + " " + bv64Hex(ins.imm.offset, ins.imm.offsetHi) + ")")
      : (ins.imm.offset === 0 ? base.expr : "(bvadd " + base.expr + " " + bv32(ins.imm.offset) + ")");
    if (m === "v128.store") {
      const ls = lanesOf(val);
      let curMem = s.mem;
      for (let i = 0; i < 16; i++) {
        const a = i === 0 ? addr : "(bvadd " + addr + " " + (isMemory64 ? bv64Int(i) : bv32(i)) + ")";
        curMem = "(store " + curMem + " " + a + " " + (ls[i] as string) + ")";
      }
      s.mem = curMem;
      return { ok: true, next: [s] };
    }
    const stVal =
      m === "i32.store8" || m === "i64.store8" ? "((_ extract 7 0) " + val.expr + ")" :
      m === "i32.store16" || m === "i64.store16" ? "((_ extract 15 0) " + val.expr + ")" :
      m === "i64.store32" ? "((_ extract 31 0) " + val.expr + ")" :
      val.expr;
    s.mem = storeMem(s.mem, addr, stVal, nb, isMemory64);
    return { ok: true, next: [s] };
  }

  // WebAssembly Threads & Atomics (0xfe) on unshared memory (`single-thread-atomics`)
  if (ins.opcode === 0xfe) {
    if (!allowThreads) {
      return { ok: false, code: "prove-unsupported-insn", message: `atomic instruction '${m}' requires --target wasm32-threads or wasm64-threads` };
    }
    const sub = ins.subOpcode;
    if (sub === 0x03) {
      // atomic.fence: sequential no-op on unshared single-thread memory
      return { ok: true, next: [s] };
    }
    if (ins.imm.kind !== "memarg") {
      return { ok: false, code: "prove-decode-failed", message: `${m} missing memarg immediate` };
    }
    const emitAtomicAddrAndChecks = (baseExpr: string, nb: number): string => {
      if (isMemory64) {
        s.trapChecks.push(boundsCheck66(baseExpr, ins.imm.kind === "memarg" ? ins.imm.offset : 0, ins.imm.kind === "memarg" ? ins.imm.offsetHi : 0, nb, memBytes));
      } else {
        s.trapChecks.push(boundsCheck33(baseExpr, ins.imm.kind === "memarg" ? ins.imm.offset : 0, nb, memBytes));
      }
      const offLo = ins.imm.kind === "memarg" ? ins.imm.offset : 0;
      const offHi = ins.imm.kind === "memarg" ? ins.imm.offsetHi : 0;
      const addr = isMemory64
        ? (offLo === 0 && offHi === 0 ? baseExpr : "(bvadd " + baseExpr + " " + bv64Hex(offLo, offHi) + ")")
        : (offLo === 0 ? baseExpr : "(bvadd " + baseExpr + " " + bv32(offLo) + ")");
      if (nb > 1) {
        const alignMask = isMemory64 ? bv64Int(nb - 1) : bv32(nb - 1);
        const alignZero = isMemory64 ? bv64Int(0) : bv32(0);
        s.trapChecks.push("(= (bvand " + addr + " " + alignMask + ") " + alignZero + ")");
      }
      return addr;
    };
    if (sub === 0x00) {
      // memory.atomic.notify: [addr, count: i32] -> [i32]
      const cnt = s.stack.pop();
      const base = s.stack.pop();
      if (!cnt || !base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      emitAtomicAddrAndChecks(base.expr, 4);
      if ((interferenceHavoc || conditionalMode) && mem0IsShared) {
        const sym = prefix + "_wnotify_" + String(s.nextFillId);
        s.nextFillId += 1;
        const decl = "(declare-const " + sym + " (_ BitVec 32))";
        const bound = "(bvule " + sym + " " + cnt.expr + ")";
        if (!chargeWasmChars(s.termBudget, decl.length + bound.length)) {
          return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
        }
        s.extraDecls.push(decl);
        s.extraAsserts.push(bound);
        s.stack.push({ type: "i32", expr: sym });
      } else {
        s.stack.push({ type: "i32", expr: bv32(0) });
      }
      return { ok: true, next: [s] };
    }
    if (sub === 0x01 || sub === 0x02) {
      // memory.atomic.wait32 / wait64
      const nb = sub === 0x02 ? 8 : 4;
      const timeout = s.stack.pop();
      const exp = s.stack.pop();
      const base = s.stack.pop();
      if (!timeout || !exp || !base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      if ((interferenceHavoc || conditionalMode) && mem0IsShared) {
        if (blockingContext !== "worker") {
          return {
            ok: false,
            code: "prove-wait-requires-worker-context",
            message: `${m} cannot block on the main thread under shared-memory concurrency: declare the module worker-only with --blocking-context worker`,
          };
        }
        emitAtomicAddrAndChecks(base.expr, nb);
        if (!isNonNegativeWaitTimeout(timeout.expr, s.extraAsserts)) {
          return {
            ok: false,
            code: "prove-unbounded-atomic-wait",
            message: `${m} requires a proven finite non-negative timeout under interference-havoc`,
          };
        }
        const sym = prefix + "_wwait_" + String(s.nextFillId);
        s.nextFillId += 1;
        const decl = "(declare-const " + sym + " (_ BitVec 32))";
        const bound = "(bvule " + sym + " #x00000002)";
        if (!chargeWasmChars(s.termBudget, decl.length + bound.length)) {
          return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
        }
        s.extraDecls.push(decl);
        s.extraAsserts.push(bound);
        s.stack.push({ type: "i32", expr: sym });
        return { ok: true, next: [s] };
      }
      // On unshared memory, memory.atomic.wait32 / wait64 ALWAYS traps at runtime!
      emitAtomicAddrAndChecks(base.expr, nb);
      s.loc = { kind: "trapped" };
      return { ok: true, next: [s] };
    }
    if (sub !== null && sub >= 0x10 && sub <= 0x4e) {
      const slot = (sub - 0x10) % 7;
      const slotWidths: readonly number[] = [4, 8, 1, 2, 1, 2, 4];
      const slotTypes: readonly ("i32" | "i64")[] = ["i32", "i64", "i32", "i32", "i64", "i64", "i64"];
      const nb = slotWidths[slot] as number;
      const valType = slotTypes[slot] as "i32" | "i64";
      const valBits = valType === "i64" ? 64 : 32;
      const narrowBits = nb * 8;
      const narrowOf = (expr: string): string =>
        narrowBits < valBits ? "((_ extract " + String(narrowBits - 1) + " 0) " + expr + ")" : expr;
      const zextOf = (raw: string): string =>
        narrowBits < valBits ? "((_ zero_extend " + String(valBits - narrowBits) + ") " + raw + ")" : raw;

      const allocRgPartner = (bits: WasmRgBits, tag: string): string | null =>
        freshOpaqueBv(s, prefix + "_" + tag, "(_ BitVec " + String(bits) + ")");
      const recordRgObs = (obsAddr: string, obsNb: number, obsVal: string): void => {
        if (relyGuarantee === null) return;
        if (s.rgObs === undefined) s.rgObs = [];
        if (s.rgObs.length < MAX_WASM_RG_OBS_PER_PATH) {
          s.rgObs.push({ addrExpr: obsAddr, nb: obsNb, valExpr: obsVal });
        }
      };
      // Snapshot rely-guarantee obligations strictly on the path prefix UP TO this atomic write so
      // no downstream rely assumption (which might contradict an invalid write observation) can
      // vacuously discharge this guarantee or later postconditions.
      const pushRgGuaranteePrefix = (formula: string): boolean => {
        if (!chargeWasmChars(s.termBudget, formula.length)) return false;
        if (s.rgGuaranteeChecks === undefined) s.rgGuaranteeChecks = [];
        s.rgGuaranteeChecks.push({
          tag: "rg_" + String(curIdx) + "_" + String(s.rgGuaranteeChecks.length),
          decls: s.extraDecls.slice(),
          asserts: s.extraAsserts.slice(),
          path: s.path.slice(),
          reqs: [formula],
        });
        return true;
      };

      if (sub <= 0x16) {
        // Atomic load
        const base = s.stack.pop();
        if (!base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
        const addr = emitAtomicAddrAndChecks(base.expr, nb);
        let raw: string;
        if (conditionalMode) {
          const freshRaw = freshOpaqueBv(s, prefix + "_aload", "(_ BitVec " + String(nb * 8) + ")");
          if (freshRaw === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
          if (relyGuarantee !== null) {
            const relyCond = buildRgRelyAssumption(addr, nb, freshRaw, relyGuarantee, isMemory64, rgResolvedEnv, s.rgObs);
            if (relyCond !== null) {
              if (!chargeWasmChars(s.termBudget, relyCond.length)) {
                return { ok: false, code: "prove-term-budget", message: "wasm rely-guarantee term size budget exceeded" };
              }
              s.extraAsserts.push(relyCond);
            }
            recordRgObs(addr, nb, freshRaw);
          }
          raw = freshRaw;
        } else {
          if (interferenceHavoc) {
            if (havocMem(s, prefix, isMemory64) === null) {
              return { ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
            }
          }
          raw = loadMem(s.mem, addr, nb, isMemory64);
        }
        const shared = shareWasmExpr(s, valType, zextOf(raw), prefix);
        if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
        s.stack.push({ type: valType, expr: shared });
        return { ok: true, next: [s] };
      }
      if (sub <= 0x1d) {
        // Atomic store
        const val = s.stack.pop();
        const base = s.stack.pop();
        if (!val || !base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
        const addr = emitAtomicAddrAndChecks(base.expr, nb);
        const writtenNarrow = narrowOf(val.expr);
        if (conditionalMode) {
          if (relyGuarantee !== null) {
            const gRes = buildRgGuaranteeObligation(
              addr, nb, null, writtenNarrow, relyGuarantee, isMemory64, rgResolvedEnv, s.rgObs, allocRgPartner,
            );
            if (!gRes.ok) return { ok: false, code: "prove-rg-guarantee-unsupported", message: gRes.message };
            if (gRes.formula !== null) {
              if (!pushRgGuaranteePrefix(gRes.formula)) {
                return { ok: false, code: "prove-term-budget", message: "wasm rely-guarantee term size budget exceeded" };
              }
              s.trapChecks.push(gRes.formula);
            }
            recordRgObs(addr, nb, writtenNarrow);
          }
          // Concurrent threads may immediately overwrite the atomic_only cell: store a fresh opaque value.
          const postAtomic = freshOpaqueBv(s, prefix + "_astore", "(_ BitVec " + String(nb * 8) + ")");
          if (postAtomic === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
          s.mem = storeMem(s.mem, addr, postAtomic, nb, isMemory64);
        } else {
          s.mem = storeMem(s.mem, addr, writtenNarrow, nb, isMemory64);
        }
        return { ok: true, next: [s] };
      }
      if (sub <= 0x47) {
        // Atomic RMW: add (0x1e..0x24), sub (0x25..0x2b), and (0x2c..0x32), or (0x33..0x39), xor (0x3a..0x40), xchg (0x41..0x47)
        const val = s.stack.pop();
        const base = s.stack.pop();
        if (!val || !base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
        const addr = emitAtomicAddrAndChecks(base.expr, nb);
        let oldRaw: string;
        if (conditionalMode) {
          const freshOld = freshOpaqueBv(s, prefix + "_armw", "(_ BitVec " + String(nb * 8) + ")");
          if (freshOld === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
          if (relyGuarantee !== null) {
            const relyCond = buildRgRelyAssumption(addr, nb, freshOld, relyGuarantee, isMemory64, rgResolvedEnv, s.rgObs);
            if (relyCond !== null) {
              if (!chargeWasmChars(s.termBudget, relyCond.length)) {
                return { ok: false, code: "prove-term-budget", message: "wasm rely-guarantee term size budget exceeded" };
              }
              s.extraAsserts.push(relyCond);
            }
          }
          oldRaw = freshOld;
        } else {
          if (interferenceHavoc) {
            if (havocMem(s, prefix, isMemory64) === null) {
              return { ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
            }
          }
          oldRaw = loadMem(s.mem, addr, nb, isMemory64);
        }
        const oldShared = shareWasmExpr(s, valType, zextOf(oldRaw), prefix);
        if (oldShared === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
        const oldNarrow = narrowOf(oldShared);
        const rhsNarrow = narrowOf(val.expr);
        const fam = Math.floor((sub - 0x1e) / 7);
        const newNarrow =
          fam === 0 ? "(bvadd " + oldNarrow + " " + rhsNarrow + ")" :
          fam === 1 ? "(bvsub " + oldNarrow + " " + rhsNarrow + ")" :
          fam === 2 ? "(bvand " + oldNarrow + " " + rhsNarrow + ")" :
          fam === 3 ? "(bvor " + oldNarrow + " " + rhsNarrow + ")" :
          fam === 4 ? "(bvxor " + oldNarrow + " " + rhsNarrow + ")" :
          rhsNarrow;
        if (conditionalMode) {
          if (relyGuarantee !== null) {
            const gRes = buildRgGuaranteeObligation(
              addr, nb, oldNarrow, newNarrow, relyGuarantee, isMemory64, rgResolvedEnv, s.rgObs, allocRgPartner,
            );
            if (!gRes.ok) return { ok: false, code: "prove-rg-guarantee-unsupported", message: gRes.message };
            if (gRes.formula !== null) {
              if (!pushRgGuaranteePrefix(gRes.formula)) {
                return { ok: false, code: "prove-term-budget", message: "wasm rely-guarantee term size budget exceeded" };
              }
              s.trapChecks.push(gRes.formula);
            }
            recordRgObs(addr, nb, newNarrow);
          }
          const postAtomic = freshOpaqueBv(s, prefix + "_armw_post", "(_ BitVec " + String(nb * 8) + ")");
          if (postAtomic === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
          s.mem = storeMem(s.mem, addr, postAtomic, nb, isMemory64);
        } else {
          s.mem = storeMem(s.mem, addr, newNarrow, nb, isMemory64);
        }
        s.stack.push({ type: valType, expr: oldShared });
        return { ok: true, next: [s] };
      }
      // Atomic cmpxchg (0x48..0x4e): [addr, expected, replacement] -> [old]
      const rep = s.stack.pop();
      const exp = s.stack.pop();
      const base = s.stack.pop();
      if (!rep || !exp || !base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const addr = emitAtomicAddrAndChecks(base.expr, nb);
      let oldRaw: string;
      if (conditionalMode) {
        const freshOld = freshOpaqueBv(s, prefix + "_acx", "(_ BitVec " + String(nb * 8) + ")");
        if (freshOld === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
        if (relyGuarantee !== null) {
          const relyCond = buildRgRelyAssumption(addr, nb, freshOld, relyGuarantee, isMemory64, rgResolvedEnv, s.rgObs);
          if (relyCond !== null) {
            if (!chargeWasmChars(s.termBudget, relyCond.length)) {
              return { ok: false, code: "prove-term-budget", message: "wasm rely-guarantee term size budget exceeded" };
            }
            s.extraAsserts.push(relyCond);
          }
        }
        oldRaw = freshOld;
      } else {
        if (interferenceHavoc) {
          if (havocMem(s, prefix, isMemory64) === null) {
            return { ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
          }
        }
        oldRaw = loadMem(s.mem, addr, nb, isMemory64);
      }
      const oldShared = shareWasmExpr(s, valType, zextOf(oldRaw), prefix);
      if (oldShared === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
      const oldNarrow = narrowOf(oldShared);
      const expNarrow = narrowOf(exp.expr);
      const repNarrow = narrowOf(rep.expr);
      const writeNarrow = "(ite (= " + oldNarrow + " " + expNarrow + ") " + repNarrow + " " + oldNarrow + ")";
      if (conditionalMode) {
        if (relyGuarantee !== null) {
          const gRes = buildRgGuaranteeObligation(
            addr, nb, oldNarrow, writeNarrow, relyGuarantee, isMemory64, rgResolvedEnv, s.rgObs, allocRgPartner,
          );
          if (!gRes.ok) return { ok: false, code: "prove-rg-guarantee-unsupported", message: gRes.message };
          if (gRes.formula !== null) {
            if (!pushRgGuaranteePrefix(gRes.formula)) {
              return { ok: false, code: "prove-term-budget", message: "wasm rely-guarantee term size budget exceeded" };
            }
            s.trapChecks.push(gRes.formula);
          }
          recordRgObs(addr, nb, writeNarrow);
        }
        const postAtomic = freshOpaqueBv(s, prefix + "_acx_post", "(_ BitVec " + String(nb * 8) + ")");
        if (postAtomic === null) return { ok: false, code: "prove-term-budget", message: "wasm atomic term size budget exceeded" };
        s.mem = storeMem(s.mem, addr, postAtomic, nb, isMemory64);
      } else {
        s.mem = storeMem(s.mem, addr, writeNarrow, nb, isMemory64);
      }
      s.stack.push({ type: valType, expr: oldShared });
      return { ok: true, next: [s] };
    }
    return { ok: false, code: "prove-unsupported-insn", message: `unsupported 0xfe sub-opcode ${String(sub)} (${m})` };
  }

  // Bulk memory.fill(dst, val, len)
  if (m === "memory.fill") {
    const len = s.stack.pop(); const val = s.stack.pop(); const dst = s.stack.pop();
    if (!len || !val || !dst) return { ok: false, code: "prove-decode-failed", message: "memory.fill underflow" };
    if (isMemory64) {
      // Exact 65-bit unsigned bounds check for 2-term sum: dst64 + len64 <= memBytes (max 2^65 - 2 < 2^65).
      s.trapChecks.push("(bvule (bvadd ((_ zero_extend 1) " + dst.expr + ") ((_ zero_extend 1) " + len.expr + ")) " + memBytesBv65(memBytes) + ")");
    } else {
      // Security Review Finding 6: exact 64-bit unsigned bounds check: dst + len <= memBytes (zero wraparound)
      s.trapChecks.push("(bvule (bvadd ((_ zero_extend 32) " + dst.expr + ") ((_ zero_extend 32) " + len.expr + ")) " + memBytesBv64(memBytes) + ")");
    }
    const fillMem = prefix + "_mfill_" + String(s.nextFillId);
    s.nextFillId += 1;
    const addrSort = isMemory64 ? "(_ BitVec 64)" : "(_ BitVec 32)";
    s.extraDecls.push("(declare-const " + fillMem + " (Array " + addrSort + " (_ BitVec 8)))");
    const v8 = "((_ extract 7 0) " + val.expr + ")";
    const inRange = "(and (bvuge fa " + dst.expr + ") (bvult (bvsub fa " + dst.expr + ") " + len.expr + "))";
    s.extraAsserts.push("(forall ((fa " + addrSort + ")) (= (select " + fillMem + " fa) (ite " + inRange + " " + v8 + " (select " + s.mem + " fa))))");
    s.mem = fillMem;
    return { ok: true, next: [s] };
  }

  // Bulk memory.copy(dst, src, len) — exact W3C Wasm 2.0 §4.4.7 memmove semantics:
  // reading from pre-copy `s.mem` handles overlapping dst < src and dst > src identically to spec.
  if (m === "memory.copy") {
    const len = s.stack.pop(); const src = s.stack.pop(); const dst = s.stack.pop();
    if (!len || !src || !dst) return { ok: false, code: "prove-decode-failed", message: "memory.copy underflow" };
    const addrType: WasmSymType = isMemory64 ? "i64" : "i32";
    const sDst = shareWasmExpr(s, addrType, dst.expr, prefix);
    const sSrc = shareWasmExpr(s, addrType, src.expr, prefix);
    const sLen = shareWasmExpr(s, addrType, len.expr, prefix);
    if (sDst === null || sSrc === null || sLen === null) {
      return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    }
    if (isMemory64) {
      const lim65 = memBytesBv65(memBytes);
      s.trapChecks.push("(bvule (bvadd ((_ zero_extend 1) " + sDst + ") ((_ zero_extend 1) " + sLen + ")) " + lim65 + ")");
      s.trapChecks.push("(bvule (bvadd ((_ zero_extend 1) " + sSrc + ") ((_ zero_extend 1) " + sLen + ")) " + lim65 + ")");
    } else {
      const lim64 = memBytesBv64(memBytes);
      s.trapChecks.push("(bvule (bvadd ((_ zero_extend 32) " + sDst + ") ((_ zero_extend 32) " + sLen + ")) " + lim64 + ")");
      s.trapChecks.push("(bvule (bvadd ((_ zero_extend 32) " + sSrc + ") ((_ zero_extend 32) " + sLen + ")) " + lim64 + ")");
    }
    if (interferenceHavoc) {
      if (havocMem(s, prefix, isMemory64) === null) {
        return { ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
      }
    }
    const addrSort = isMemory64 ? "(_ BitVec 64)" : "(_ BitVec 32)";
    const memArrSort = "(Array " + addrSort + " (_ BitVec 8))";
    const preMem = shareBySort(s, memArrSort, s.mem, prefix);
    if (preMem === null) {
      return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    }
    const copyMem = prefix + "_mcopy_" + String(s.nextFillId);
    s.nextFillId += 1;
    const decl = "(declare-const " + copyMem + " " + memArrSort + ")";
    const inRange = "(and (bvuge ca " + sDst + ") (bvult (bvsub ca " + sDst + ") " + sLen + "))";
    const srcAddr = "(bvadd " + sSrc + " (bvsub ca " + sDst + "))";
    const ax = "(forall ((ca " + addrSort + ")) (= (select " + copyMem + " ca) (ite " + inRange + " (select " + preMem + " " + srcAddr + ") (select " + preMem + " ca))))";
    if (!chargeWasmChars(s.termBudget, decl.length + ax.length)) {
      return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    }
    s.extraDecls.push(decl);
    s.extraAsserts.push(ax);
    s.mem = copyMem;
    return { ok: true, next: [s] };
  }

  // i32 unary & conversions
  if (m === "i32.eqz") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i32.eqz underflow" };
    s.stack.push({ type: "i32", expr: "(ite (= " + a.expr + " " + bv32(0) + ") #x00000001 #x00000000)" });
    return { ok: true, next: [s] };
  }
  if (m === "i64.eqz") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i64.eqz underflow" };
    s.stack.push({ type: "i32", expr: "(ite (= " + a.expr + " #x0000000000000000) #x00000001 #x00000000)" });
    return { ok: true, next: [s] };
  }
  if (m === "i32.clz") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i32.clz underflow" };
    const sharedArg = shareWasmExpr(s, "i32", a.expr, prefix);
    if (sharedArg === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    const sharedRes = shareWasmExpr(s, "i32", i32Clz(sharedArg), prefix);
    if (sharedRes === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    s.stack.push({ type: "i32", expr: sharedRes });
    return { ok: true, next: [s] };
  }
  if (m === "i32.ctz") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i32.ctz underflow" };
    s.stack.push({ type: "i32", expr: i32Ctz(a.expr) });
    return { ok: true, next: [s] };
  }
  if (m === "i64.clz") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i64.clz underflow" };
    const sharedArg = shareWasmExpr(s, "i64", a.expr, prefix);
    if (sharedArg === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    const sharedRes = shareWasmExpr(s, "i64", i64Clz(sharedArg), prefix);
    if (sharedRes === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    s.stack.push({ type: "i64", expr: sharedRes });
    return { ok: true, next: [s] };
  }
  if (m === "i64.ctz") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i64.ctz underflow" };
    s.stack.push({ type: "i64", expr: i64Ctz(a.expr) });
    return { ok: true, next: [s] };
  }
  if (m === "i32.popcnt" || m === "i64.popcnt") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const ty: "i32" | "i64" = m === "i32.popcnt" ? "i32" : "i64";
    const pop = wasmPopcnt(s, ty, a.expr, prefix);
    if (pop === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    s.stack.push({ type: ty, expr: pop });
    return { ok: true, next: [s] };
  }
  if (m === "i32.extend8_s" || m === "i32.extend16_s") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const hiBit = m === "i32.extend8_s" ? "7" : "15";
    const extBits = m === "i32.extend8_s" ? "24" : "16";
    const shared = shareWasmExpr(s, "i32", "((_ sign_extend " + extBits + ") ((_ extract " + hiBit + " 0) " + a.expr + "))", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    s.stack.push({ type: "i32", expr: shared });
    return { ok: true, next: [s] };
  }
  if (m === "i64.extend8_s" || m === "i64.extend16_s" || m === "i64.extend32_s") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const hiBit = m === "i64.extend8_s" ? "7" : m === "i64.extend16_s" ? "15" : "31";
    const extBits = m === "i64.extend8_s" ? "56" : m === "i64.extend16_s" ? "48" : "32";
    const shared = shareWasmExpr(s, "i64", "((_ sign_extend " + extBits + ") ((_ extract " + hiBit + " 0) " + a.expr + "))", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    s.stack.push({ type: "i64", expr: shared });
    return { ok: true, next: [s] };
  }
  if (m === "i32.wrap_i64") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i32.wrap_i64 underflow" };
    s.stack.push({ type: "i32", expr: "((_ extract 31 0) " + a.expr + ")" });
    return { ok: true, next: [s] };
  }
  if (m === "i64.extend_i32_u" || m === "i64.extend_i32_s") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const ext = m === "i64.extend_i32_u" ? "zero_extend" : "sign_extend";
    s.stack.push({ type: "i64", expr: "((_ " + ext + " 32) " + a.expr + ")" });
    return { ok: true, next: [s] };
  }

  // i32 binary arithmetic / bitwise / shift
  if (
    m === "i32.add" || m === "i32.sub" || m === "i32.mul" || m === "i32.and" || m === "i32.or" || m === "i32.xor" ||
    m === "i32.shl" || m === "i32.shr_u" || m === "i32.shr_s"
  ) {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    let rhs = b.expr;
    if (m === "i32.shl" || m === "i32.shr_u" || m === "i32.shr_s") rhs = "(bvand " + b.expr + " #x0000001f)";
    const opMap: Record<string, string> = {
      "i32.add": "bvadd", "i32.sub": "bvsub", "i32.mul": "bvmul",
      "i32.and": "bvand", "i32.or": "bvor", "i32.xor": "bvxor",
      "i32.shl": "bvshl", "i32.shr_u": "bvlshr", "i32.shr_s": "bvashr",
    };
    const shared = shareWasmExpr(s, "i32", "(" + (opMap[m] as string) + " " + a.expr + " " + rhs + ")", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    s.stack.push({ type: "i32", expr: shared });
    return { ok: true, next: [s] };
  }

  // i32 rotations (exact W3C Wasm 2.0 §4.3.2: k = b mod 32; k == 0 shifts opposite direction by 32 -> 0)
  if (m === "i32.rotl" || m === "i32.rotr") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const sa = shareWasmExpr(s, "i32", a.expr, prefix);
    const sk = shareWasmExpr(s, "i32", "(bvand " + b.expr + " #x0000001f)", prefix);
    if (sa === null || sk === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    const inv = "(bvsub #x00000020 " + sk + ")";
    const rotExpr = m === "i32.rotl"
      ? "(bvor (bvshl " + sa + " " + sk + ") (bvlshr " + sa + " " + inv + "))"
      : "(bvor (bvlshr " + sa + " " + sk + ") (bvshl " + sa + " " + inv + "))";
    const shared = shareWasmExpr(s, "i32", rotExpr, prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    s.stack.push({ type: "i32", expr: shared });
    return { ok: true, next: [s] };
  }

  // Guarded i32 unsigned division / remainder (exact trap check b != 0)
  if (m === "i32.div_u" || m === "i32.rem_u") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    s.trapChecks.push("(not (= " + b.expr + " #x00000000))");
    const smtOp = m === "i32.div_u" ? "bvudiv" : "bvurem";
    const shared = shareWasmExpr(s, "i32", "(" + smtOp + " " + a.expr + " " + b.expr + ")", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    s.stack.push({ type: "i32", expr: shared });
    return { ok: true, next: [s] };
  }

  // Guarded i32 signed division / remainder (W3C Wasm 2.0 §4.3.2:
  // i32.div_s traps on b == 0 OR (a == INT32_MIN && b == -1);
  // i32.rem_s traps ONLY on b == 0, and INT32_MIN rem_s -1 == 0 without trapping!)
  if (m === "i32.div_s" || m === "i32.rem_s") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const sa = shareWasmExpr(s, "i32", a.expr, prefix);
    const sb = shareWasmExpr(s, "i32", b.expr, prefix);
    if (sa === null || sb === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    if (m === "i32.div_s") {
      s.trapChecks.push("(and (not (= " + sb + " #x00000000)) (not (and (= " + sa + " #x80000000) (= " + sb + " #xffffffff))))");
    } else {
      s.trapChecks.push("(not (= " + sb + " #x00000000))");
    }
    const smtOp = m === "i32.div_s" ? "bvsdiv" : "bvsrem";
    const shared = shareWasmExpr(s, "i32", "(" + smtOp + " " + sa + " " + sb + ")", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    s.stack.push({ type: "i32", expr: shared });
    return { ok: true, next: [s] };
  }

  // i32 comparisons
  if (
    m === "i32.eq" || m === "i32.ne" || m === "i32.lt_u" || m === "i32.lt_s" || m === "i32.le_u" || m === "i32.le_s" ||
    m === "i32.gt_u" || m === "i32.gt_s" || m === "i32.ge_u" || m === "i32.ge_s"
  ) {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    let cond = "";
    if (m === "i32.eq") cond = "(= " + a.expr + " " + b.expr + ")";
    else if (m === "i32.ne") cond = "(not (= " + a.expr + " " + b.expr + "))";
    else {
      const cmpMap: Record<string, string> = {
        "i32.lt_u": "bvult", "i32.lt_s": "bvslt", "i32.le_u": "bvule", "i32.le_s": "bvsle",
        "i32.gt_u": "bvugt", "i32.gt_s": "bvsgt", "i32.ge_u": "bvuge", "i32.ge_s": "bvsge",
      };
      cond = "(" + (cmpMap[m] as string) + " " + a.expr + " " + b.expr + ")";
    }
    const shared = shareWasmExpr(s, "i32", "(ite " + cond + " #x00000001 #x00000000)", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" };
    s.stack.push({ type: "i32", expr: shared });
    return { ok: true, next: [s] };
  }

  // i64 binary arithmetic / bitwise / shift / comparison
  if (
    m === "i64.add" || m === "i64.sub" || m === "i64.mul" || m === "i64.and" || m === "i64.or" || m === "i64.xor" ||
    m === "i64.shl" || m === "i64.shr_u" || m === "i64.shr_s"
  ) {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    let rhs = b.expr;
    if (m === "i64.shl" || m === "i64.shr_u" || m === "i64.shr_s") rhs = "(bvand " + b.expr + " #x000000000000003f)";
    const opMap: Record<string, string> = {
      "i64.add": "bvadd", "i64.sub": "bvsub", "i64.mul": "bvmul",
      "i64.and": "bvand", "i64.or": "bvor", "i64.xor": "bvxor",
      "i64.shl": "bvshl", "i64.shr_u": "bvlshr", "i64.shr_s": "bvashr",
    };
    const shared = shareWasmExpr(s, "i64", "(" + (opMap[m] as string) + " " + a.expr + " " + rhs + ")", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    s.stack.push({ type: "i64", expr: shared });
    return { ok: true, next: [s] };
  }

  // Opt-in WebAssembly Wide Arithmetic proposal (0xfc 19..22):
  // i64.add128 / i64.sub128: [lhs_lo, lhs_hi, rhs_lo, rhs_hi] -> [res_lo, res_hi]
  if (m === "i64.add128" || m === "i64.sub128") {
    const rhsHi = s.stack.pop();
    const rhsLo = s.stack.pop();
    const lhsHi = s.stack.pop();
    const lhsLo = s.stack.pop();
    if (!lhsLo || !lhsHi || !rhsLo || !rhsHi) {
      return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    }
    const bvOp = m === "i64.add128" ? "bvadd" : "bvsub";
    const lhs128 = "(concat " + lhsHi.expr + " " + lhsLo.expr + ")";
    const rhs128 = "(concat " + rhsHi.expr + " " + rhsLo.expr + ")";
    const res128 = shareBySort(s, "(_ BitVec 128)", "(" + bvOp + " " + lhs128 + " " + rhs128 + ")", prefix);
    if (res128 === null) return { ok: false, code: "prove-term-budget", message: "wasm wide-arithmetic term budget exceeded" };
    const resLo = shareWasmExpr(s, "i64", "((_ extract 63 0) " + res128 + ")", prefix);
    if (resLo === null) return { ok: false, code: "prove-term-budget", message: "wasm wide-arithmetic term budget exceeded" };
    const resHi = shareWasmExpr(s, "i64", "((_ extract 127 64) " + res128 + ")", prefix);
    if (resHi === null) return { ok: false, code: "prove-term-budget", message: "wasm wide-arithmetic term budget exceeded" };
    s.stack.push({ type: "i64", expr: resLo });
    s.stack.push({ type: "i64", expr: resHi });
    return { ok: true, next: [s] };
  }
  // i64.mul_wide_s / i64.mul_wide_u: [lhs, rhs] -> [res_lo, res_hi]
  if (m === "i64.mul_wide_s" || m === "i64.mul_wide_u") {
    const rhs = s.stack.pop();
    const lhs = s.stack.pop();
    if (!lhs || !rhs) {
      return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    }
    const extOp = m === "i64.mul_wide_s" ? "sign_extend" : "zero_extend";
    const prod128 = shareBySort(
      s,
      "(_ BitVec 128)",
      "(bvmul ((_ " + extOp + " 64) " + lhs.expr + ") ((_ " + extOp + " 64) " + rhs.expr + "))",
      prefix,
    );
    if (prod128 === null) return { ok: false, code: "prove-term-budget", message: "wasm wide-arithmetic term budget exceeded" };
    const resLo = shareWasmExpr(s, "i64", "((_ extract 63 0) " + prod128 + ")", prefix);
    if (resLo === null) return { ok: false, code: "prove-term-budget", message: "wasm wide-arithmetic term budget exceeded" };
    const resHi = shareWasmExpr(s, "i64", "((_ extract 127 64) " + prod128 + ")", prefix);
    if (resHi === null) return { ok: false, code: "prove-term-budget", message: "wasm wide-arithmetic term budget exceeded" };
    s.stack.push({ type: "i64", expr: resLo });
    s.stack.push({ type: "i64", expr: resHi });
    return { ok: true, next: [s] };
  }

  // i64 rotations (exact W3C Wasm 2.0 §4.3.2: k = b mod 64; k == 0 shifts opposite direction by 64 -> 0)
  if (m === "i64.rotl" || m === "i64.rotr") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const sa = shareWasmExpr(s, "i64", a.expr, prefix);
    const sk = shareWasmExpr(s, "i64", "(bvand " + b.expr + " #x000000000000003f)", prefix);
    if (sa === null || sk === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    const inv = "(bvsub #x0000000000000040 " + sk + ")";
    const rotExpr = m === "i64.rotl"
      ? "(bvor (bvshl " + sa + " " + sk + ") (bvlshr " + sa + " " + inv + "))"
      : "(bvor (bvlshr " + sa + " " + sk + ") (bvshl " + sa + " " + inv + "))";
    const shared = shareWasmExpr(s, "i64", rotExpr, prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    s.stack.push({ type: "i64", expr: shared });
    return { ok: true, next: [s] };
  }

  // Guarded i64 unsigned division / remainder (exact trap check b != 0)
  if (m === "i64.div_u" || m === "i64.rem_u") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    s.trapChecks.push("(not (= " + b.expr + " #x0000000000000000))");
    const smtOp = m === "i64.div_u" ? "bvudiv" : "bvurem";
    const shared = shareWasmExpr(s, "i64", "(" + smtOp + " " + a.expr + " " + b.expr + ")", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    s.stack.push({ type: "i64", expr: shared });
    return { ok: true, next: [s] };
  }

  // Guarded i64 signed division / remainder (W3C Wasm 2.0 §4.3.2:
  // i64.div_s traps on b == 0 OR (a == INT64_MIN && b == -1);
  // i64.rem_s traps ONLY on b == 0, and INT64_MIN rem_s -1 == 0 without trapping!)
  if (m === "i64.div_s" || m === "i64.rem_s") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const sa = shareWasmExpr(s, "i64", a.expr, prefix);
    const sb = shareWasmExpr(s, "i64", b.expr, prefix);
    if (sa === null || sb === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    if (m === "i64.div_s") {
      s.trapChecks.push("(and (not (= " + sb + " #x0000000000000000)) (not (and (= " + sa + " #x8000000000000000) (= " + sb + " #xffffffffffffffff))))");
    } else {
      s.trapChecks.push("(not (= " + sb + " #x0000000000000000))");
    }
    const smtOp = m === "i64.div_s" ? "bvsdiv" : "bvsrem";
    const shared = shareWasmExpr(s, "i64", "(" + smtOp + " " + sa + " " + sb + ")", prefix);
    if (shared === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded" };
    s.stack.push({ type: "i64", expr: shared });
    return { ok: true, next: [s] };
  }
  if (
    m === "i64.eq" || m === "i64.ne" || m === "i64.lt_u" || m === "i64.lt_s" || m === "i64.le_u" || m === "i64.le_s" ||
    m === "i64.gt_u" || m === "i64.gt_s" || m === "i64.ge_u" || m === "i64.ge_s"
  ) {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    let cond = "";
    if (m === "i64.eq") cond = "(= " + a.expr + " " + b.expr + ")";
    else if (m === "i64.ne") cond = "(not (= " + a.expr + " " + b.expr + "))";
    else {
      const cmpMap: Record<string, string> = {
        "i64.lt_u": "bvult", "i64.lt_s": "bvslt", "i64.le_u": "bvule", "i64.le_s": "bvsle",
        "i64.gt_u": "bvugt", "i64.gt_s": "bvsgt", "i64.ge_u": "bvuge", "i64.ge_s": "bvsge",
      };
      cond = "(" + (cmpMap[m] as string) + " " + a.expr + " " + b.expr + ")";
    }
    s.stack.push({ type: "i32", expr: "(ite " + cond + " #x00000001 #x00000000)" });
    return { ok: true, next: [s] };
  }

  // SIMD128 (0xfd) core byte-scan primitives (exact 16x8-bit / 8x16-bit / 4x32-bit lane fast-paths!)
  if (m === "i8x16.splat") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i8x16.splat underflow" };
    const b = a.expr === "#x00000000" ? "#x00" : "((_ extract 7 0) " + a.expr + ")";
    const lanes: string[] = [];
    for (let i = 0; i < 16; i++) lanes.push(b);
    s.stack.push(makeV128FromLanes(lanes));
    return { ok: true, next: [s] };
  }
  if (m === "i8x16.eq" || m === "i8x16.ne" || m === "i8x16.lt_u" || m === "i8x16.le_u" || m === "i8x16.gt_u" || m === "i8x16.ge_u") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanesOf(a);
    const lb = lanesOf(b);
    const out: string[] = [];
    const bls: string[] = [];
    for (let i = 0; i < 16; i++) {
      const xa = la[i] as string;
      const xb = lb[i] as string;
      const cond =
        m === "i8x16.eq" ? "(= " + xa + " " + xb + ")" :
        m === "i8x16.ne" ? "(not (= " + xa + " " + xb + "))" :
        m === "i8x16.lt_u" ? "(bvult " + xa + " " + xb + ")" :
        m === "i8x16.le_u" ? "(bvule " + xa + " " + xb + ")" :
        m === "i8x16.gt_u" ? "(bvugt " + xa + " " + xb + ")" :
        "(bvuge " + xa + " " + xb + ")";
      bls.push(cond);
      out.push("(ite " + cond + " #xff #x00)");
    }
    s.stack.push(makeV128FromLanes(out, bls));
    return { ok: true, next: [s] };
  }
  if (m === "v128.and" || m === "v128.or" || m === "v128.xor") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const bvOp = m === "v128.and" ? "bvand" : m === "v128.or" ? "bvor" : "bvxor";
    if (a.lanes16 !== undefined && b.lanes16 !== undefined) {
      const out16: string[] = [];
      for (let i = 0; i < 8; i++) out16.push("(" + bvOp + " " + (a.lanes16[i] as string) + " " + (b.lanes16[i] as string) + ")");
      s.stack.push(makeV128FromLanes16(out16));
      return { ok: true, next: [s] };
    }
    if (a.lanes32 !== undefined && b.lanes32 !== undefined) {
      const out32: string[] = [];
      for (let i = 0; i < 4; i++) out32.push("(" + bvOp + " " + (a.lanes32[i] as string) + " " + (b.lanes32[i] as string) + ")");
      s.stack.push(makeV128FromLanes32(out32));
      return { ok: true, next: [s] };
    }
    const la = lanesOf(a);
    const lb = lanesOf(b);
    const out: string[] = [];
    let bls: string[] | undefined = undefined;
    if (a.boolLanes !== undefined && b.boolLanes !== undefined && (m === "v128.or" || m === "v128.and")) {
      bls = [];
      const bop = m === "v128.or" ? "or" : "and";
      for (let i = 0; i < 16; i++) {
        const c = "(" + bop + " " + (a.boolLanes[i] as string) + " " + (b.boolLanes[i] as string) + ")";
        bls.push(c);
        out.push("(ite " + c + " #xff #x00)");
      }
    } else {
      for (let i = 0; i < 16; i++) out.push("(" + bvOp + " " + (la[i] as string) + " " + (lb[i] as string) + ")");
    }
    s.stack.push(makeV128FromLanes(out, bls));
    return { ok: true, next: [s] };
  }
  if (m === "v128.andnot") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: "v128.andnot underflow" };
    const la = lanesOf(a);
    const lb = lanesOf(b);
    const out: string[] = [];
    let bls: string[] | undefined = undefined;
    if (a.boolLanes !== undefined && b.boolLanes !== undefined) {
      bls = [];
      for (let i = 0; i < 16; i++) {
        const c = "(and " + (a.boolLanes[i] as string) + " (not " + (b.boolLanes[i] as string) + "))";
        bls.push(c);
        out.push("(ite " + c + " #xff #x00)");
      }
    } else {
      for (let i = 0; i < 16; i++) out.push("(bvand " + (la[i] as string) + " (bvnot " + (lb[i] as string) + "))");
    }
    s.stack.push(makeV128FromLanes(out, bls));
    return { ok: true, next: [s] };
  }
  if (m === "v128.not") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "v128.not underflow" };
    const la = lanesOf(a);
    const out: string[] = [];
    const bls = a.boolLanes !== undefined ? a.boolLanes.map((c) => "(not " + c + ")") : undefined;
    for (let i = 0; i < 16; i++) out.push("(bvnot " + (la[i] as string) + ")");
    s.stack.push(makeV128FromLanes(out, bls));
    return { ok: true, next: [s] };
  }
  if (m === "v128.bitselect") {
    const c = s.stack.pop(); const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b || !c) return { ok: false, code: "prove-decode-failed", message: "v128.bitselect underflow" };
    const la = lanesOf(a); const lb = lanesOf(b); const lc = lanesOf(c);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      out.push("(bvor (bvand " + (la[i] as string) + " " + (lc[i] as string) + ") (bvand " + (lb[i] as string) + " (bvnot " + (lc[i] as string) + ")))");
    }
    s.stack.push(makeV128FromLanes(out));
    return { ok: true, next: [s] };
  }
  if (m === "v128.any_true") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "v128.any_true underflow" };
    if (a.boolLanes !== undefined) {
      s.stack.push({ type: "i32", expr: "(ite (or " + a.boolLanes.join(" ") + ") #x00000001 #x00000000)" });
      return { ok: true, next: [s] };
    }
    const la = lanesOf(a);
    const laneDisj: string[] = [];
    for (let i = 0; i < 16; i++) laneDisj.push("(not (= " + (la[i] as string) + " #x00))");
    s.stack.push({ type: "i32", expr: "(ite (or " + laneDisj.join(" ") + ") #x00000001 #x00000000)" });
    return { ok: true, next: [s] };
  }

  // Widening & splat SIMD128 loads
  if ((m === "v128.load8x8_s" || m === "v128.load8x8_u" || m === "v128.load32_splat") && ins.imm.kind === "memarg") {
    const base = s.stack.pop();
    if (!base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const nb = m === "v128.load32_splat" ? 4 : 8;
    if (isMemory64) {
      s.trapChecks.push(boundsCheck66(base.expr, ins.imm.offset, ins.imm.offsetHi, nb, memBytes));
    } else {
      s.trapChecks.push(boundsCheck33(base.expr, ins.imm.offset, nb, memBytes));
    }
    const addr = isMemory64
      ? (ins.imm.offset === 0 && ins.imm.offsetHi === 0 ? base.expr : "(bvadd " + base.expr + " " + bv64Hex(ins.imm.offset, ins.imm.offsetHi) + ")")
      : (ins.imm.offset === 0 ? base.expr : "(bvadd " + base.expr + " " + bv32(ins.imm.offset) + ")");
    if (interferenceHavoc) {
      if (havocMem(s, prefix, isMemory64) === null) {
        return { ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
      }
    }
    if (m === "v128.load32_splat") {
      const w32 = loadMem(s.mem, addr, 4, isMemory64);
      s.stack.push(makeV128FromLanes32([w32, w32, w32, w32]));
    } else {
      const ext = m === "v128.load8x8_s" ? "sign_extend" : "zero_extend";
      const out16: string[] = [];
      for (let i = 0; i < 8; i++) {
        const ai = i === 0 ? addr : "(bvadd " + addr + " " + (isMemory64 ? bv64Int(i) : bv32(i)) + ")";
        out16.push("((_ " + ext + " 8) (select " + s.mem + " " + ai + "))");
      }
      s.stack.push(makeV128FromLanes16(out16));
    }
    return { ok: true, next: [s] };
  }

  // Integer SIMD128 splats (i16x8, i32x4)
  if (m === "i16x8.splat") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i16x8.splat underflow" };
    const w16 = "((_ extract 15 0) " + a.expr + ")";
    s.stack.push(makeV128FromLanes16([w16, w16, w16, w16, w16, w16, w16, w16]));
    return { ok: true, next: [s] };
  }
  if (m === "i32x4.splat") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i32x4.splat underflow" };
    s.stack.push(makeV128FromLanes32([a.expr, a.expr, a.expr, a.expr]));
    return { ok: true, next: [s] };
  }

  // i8x16.shuffle / i8x16.swizzle
  if (m === "i8x16.shuffle" && ins.imm.kind === "shuffle") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: "i8x16.shuffle underflow" };
    // Preserve word-level 32-bit lanes on 4-byte-aligned shuffles (standard SIMD horizontal reductions).
    if (a.lanes32 !== undefined || b.lanes32 !== undefined) {
      let aligned32 = true;
      for (let k = 0; k < 4; k++) {
        const i0 = ins.imm.lanes[k * 4] as number;
        if ((i0 & 3) !== 0 ||
            ins.imm.lanes[k * 4 + 1] !== i0 + 1 ||
            ins.imm.lanes[k * 4 + 2] !== i0 + 2 ||
            ins.imm.lanes[k * 4 + 3] !== i0 + 3) {
          aligned32 = false;
          break;
        }
      }
      if (aligned32) {
        const la32 = lanes32Of(a); const lb32 = lanes32Of(b);
        const out32: string[] = [];
        for (let k = 0; k < 4; k++) {
          const i0 = ins.imm.lanes[k * 4] as number;
          out32.push(i0 < 16 ? (la32[i0 >>> 2] as string) : (lb32[(i0 - 16) >>> 2] as string));
        }
        s.stack.push(makeV128FromLanes32(out32));
        return { ok: true, next: [s] };
      }
    }
    const la = lanesOf(a); const lb = lanesOf(b);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      const idx = ins.imm.lanes[i] as number;
      out.push(idx < 16 ? (la[idx] as string) : (lb[idx - 16] as string));
    }
    s.stack.push(makeV128FromLanes(out));
    return { ok: true, next: [s] };
  }
  if (m === "i8x16.swizzle") {
    const idxVec = s.stack.pop(); const tblVec = s.stack.pop();
    if (!tblVec || !idxVec) return { ok: false, code: "prove-decode-failed", message: "i8x16.swizzle underflow" };
    const lt = lanesOf(tblVec); const li = lanesOf(idxVec);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      const idx = li[i] as string;
      let expr = "#x00";
      for (let k = 15; k >= 0; k--) {
        expr = "(ite (= " + idx + " " + bv8(k) + ") " + (lt[k] as string) + " " + expr + ")";
      }
      out.push(expr);
    }
    s.stack.push(makeV128FromLanes(out));
    return { ok: true, next: [s] };
  }

  // Integer SIMD128 lane extract / replace
  if ((m === "i8x16.extract_lane_s" || m === "i8x16.extract_lane_u") && ins.imm.kind === "lane") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const lane = lanesOf(a)[ins.imm.lane] as string;
    const ext = m === "i8x16.extract_lane_s" ? "sign_extend" : "zero_extend";
    s.stack.push({ type: "i32", expr: "((_ " + ext + " 24) " + lane + ")" });
    return { ok: true, next: [s] };
  }
  if ((m === "i16x8.extract_lane_s" || m === "i16x8.extract_lane_u") && ins.imm.kind === "lane") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const w16 = lanes16Of(a)[ins.imm.lane] as string;
    const ext = m === "i16x8.extract_lane_s" ? "sign_extend" : "zero_extend";
    s.stack.push({ type: "i32", expr: "((_ " + ext + " 16) " + w16 + ")" });
    return { ok: true, next: [s] };
  }
  if (m === "i32x4.extract_lane" && ins.imm.kind === "lane") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "i32x4.extract_lane underflow" };
    s.stack.push({ type: "i32", expr: lanes32Of(a)[ins.imm.lane] as string });
    return { ok: true, next: [s] };
  }
  if ((m === "i8x16.replace_lane" || m === "i16x8.replace_lane" || m === "i32x4.replace_lane") && ins.imm.kind === "lane") {
    const v = s.stack.pop(); const a = s.stack.pop();
    if (!v || !a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanesOf(a).slice();
    const nb = m === "i8x16.replace_lane" ? 1 : m === "i16x8.replace_lane" ? 2 : 4;
    const base = ins.imm.lane * nb;
    for (let i = 0; i < nb; i++) {
      la[base + i] = "((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + v.expr + ")";
    }
    s.stack.push(makeV128FromLanes(la));
    return { ok: true, next: [s] };
  }

  // i8x16 arithmetic & shifts
  if (m === "i8x16.add" || m === "i8x16.sub") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanesOf(a); const lb = lanesOf(b);
    const op = m === "i8x16.add" ? "bvadd" : "bvsub";
    const out: string[] = [];
    for (let i = 0; i < 16; i++) out.push("(" + op + " " + (la[i] as string) + " " + (lb[i] as string) + ")");
    s.stack.push(makeV128FromLanes(out));
    return { ok: true, next: [s] };
  }
  if (m === "i8x16.shl" || m === "i8x16.shr_u" || m === "i8x16.shr_s") {
    const sh = s.stack.pop(); const a = s.stack.pop();
    if (!a || !sh) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const amt = "(bvand ((_ extract 7 0) " + sh.expr + ") #x07)";
    const la = lanesOf(a);
    const op = m === "i8x16.shl" ? "bvshl" : m === "i8x16.shr_u" ? "bvlshr" : "bvashr";
    const out: string[] = [];
    for (let i = 0; i < 16; i++) out.push("(" + op + " " + (la[i] as string) + " " + amt + ")");
    s.stack.push(makeV128FromLanes(out));
    return { ok: true, next: [s] };
  }

  // i16x8 extend from i8x16 (low/high, s/u) and extadd_pairwise_i8x16
  if (
    m === "i16x8.extend_low_i8x16_s" || m === "i16x8.extend_high_i8x16_s" ||
    m === "i16x8.extend_low_i8x16_u" || m === "i16x8.extend_high_i8x16_u"
  ) {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanesOf(a);
    const off = m.includes("high") ? 8 : 0;
    const ext = m.endsWith("_s") ? "sign_extend" : "zero_extend";
    const out16: string[] = [];
    for (let i = 0; i < 8; i++) out16.push("((_ " + ext + " 8) " + (la[off + i] as string) + ")");
    s.stack.push(makeV128FromLanes16(out16));
    return { ok: true, next: [s] };
  }
  if (m === "i16x8.extadd_pairwise_i8x16_s" || m === "i16x8.extadd_pairwise_i8x16_u") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanesOf(a);
    const ext = m.endsWith("_s") ? "sign_extend" : "zero_extend";
    const out16: string[] = [];
    for (let i = 0; i < 8; i++) {
      const x0 = "((_ " + ext + " 8) " + (la[2 * i] as string) + ")";
      const x1 = "((_ " + ext + " 8) " + (la[2 * i + 1] as string) + ")";
      out16.push("(bvadd " + x0 + " " + x1 + ")");
    }
    s.stack.push(makeV128FromLanes16(out16));
    return { ok: true, next: [s] };
  }

  // i16x8 binary arithmetic, shifts, and extmul from i8x16
  if (m === "i16x8.add" || m === "i16x8.sub" || m === "i16x8.mul") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanes16Of(a); const lb = lanes16Of(b);
    const op = m === "i16x8.add" ? "bvadd" : m === "i16x8.sub" ? "bvsub" : "bvmul";
    const out16: string[] = [];
    for (let i = 0; i < 8; i++) out16.push("(" + op + " " + (la[i] as string) + " " + (lb[i] as string) + ")");
    s.stack.push(makeV128FromLanes16(out16));
    return { ok: true, next: [s] };
  }
  if (m === "i16x8.shl" || m === "i16x8.shr_u" || m === "i16x8.shr_s") {
    const sh = s.stack.pop(); const a = s.stack.pop();
    if (!a || !sh) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const amt = "(bvand ((_ extract 15 0) " + sh.expr + ") #x000f)";
    const la = lanes16Of(a);
    const op = m === "i16x8.shl" ? "bvshl" : m === "i16x8.shr_u" ? "bvlshr" : "bvashr";
    const out16: string[] = [];
    for (let i = 0; i < 8; i++) out16.push("(" + op + " " + (la[i] as string) + " " + amt + ")");
    s.stack.push(makeV128FromLanes16(out16));
    return { ok: true, next: [s] };
  }
  if (
    m === "i16x8.extmul_low_i8x16_s" || m === "i16x8.extmul_high_i8x16_s" ||
    m === "i16x8.extmul_low_i8x16_u" || m === "i16x8.extmul_high_i8x16_u"
  ) {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanesOf(a); const lb = lanesOf(b);
    const off = m.includes("high") ? 8 : 0;
    const ext = m.endsWith("_s") ? "sign_extend" : "zero_extend";
    const out16: string[] = [];
    for (let i = 0; i < 8; i++) {
      const x = "((_ " + ext + " 8) " + (la[off + i] as string) + ")";
      const y = "((_ " + ext + " 8) " + (lb[off + i] as string) + ")";
      out16.push("(bvmul " + x + " " + y + ")");
    }
    s.stack.push(makeV128FromLanes16(out16));
    return { ok: true, next: [s] };
  }

  // i32x4.dot_i16x8_s (exact pairwise signed i16 x i16 -> i32 dot product)
  if (m === "i32x4.dot_i16x8_s") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: "i32x4.dot_i16x8_s underflow" };
    const la = lanes16Of(a); const lb = lanes16Of(b);
    const out32: string[] = [];
    for (let i = 0; i < 4; i++) {
      const a0 = "((_ sign_extend 16) " + (la[2 * i] as string) + ")";
      const b0 = "((_ sign_extend 16) " + (lb[2 * i] as string) + ")";
      const a1 = "((_ sign_extend 16) " + (la[2 * i + 1] as string) + ")";
      const b1 = "((_ sign_extend 16) " + (lb[2 * i + 1] as string) + ")";
      out32.push("(bvadd (bvmul " + a0 + " " + b0 + ") (bvmul " + a1 + " " + b1 + "))");
    }
    s.stack.push(makeV128FromLanes32(out32));
    return { ok: true, next: [s] };
  }

  // i32x4 extend / extadd_pairwise / binary arithmetic / shifts
  if (
    m === "i32x4.extend_low_i16x8_s" || m === "i32x4.extend_high_i16x8_s" ||
    m === "i32x4.extend_low_i16x8_u" || m === "i32x4.extend_high_i16x8_u"
  ) {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanes16Of(a);
    const off = m.includes("high") ? 4 : 0;
    const ext = m.endsWith("_s") ? "sign_extend" : "zero_extend";
    const out32: string[] = [];
    for (let i = 0; i < 4; i++) out32.push("((_ " + ext + " 16) " + (la[off + i] as string) + ")");
    s.stack.push(makeV128FromLanes32(out32));
    return { ok: true, next: [s] };
  }
  if (m === "i32x4.extadd_pairwise_i16x8_s" || m === "i32x4.extadd_pairwise_i16x8_u") {
    const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanes16Of(a);
    const ext = m.endsWith("_s") ? "sign_extend" : "zero_extend";
    const out32: string[] = [];
    for (let i = 0; i < 4; i++) {
      const x0 = "((_ " + ext + " 16) " + (la[2 * i] as string) + ")";
      const x1 = "((_ " + ext + " 16) " + (la[2 * i + 1] as string) + ")";
      out32.push("(bvadd " + x0 + " " + x1 + ")");
    }
    s.stack.push(makeV128FromLanes32(out32));
    return { ok: true, next: [s] };
  }
  if (m === "i32x4.add" || m === "i32x4.sub" || m === "i32x4.mul") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = lanes32Of(a); const lb = lanes32Of(b);
    const op = m === "i32x4.add" ? "bvadd" : m === "i32x4.sub" ? "bvsub" : "bvmul";
    const out32: string[] = [];
    for (let i = 0; i < 4; i++) out32.push("(" + op + " " + (la[i] as string) + " " + (lb[i] as string) + ")");
    s.stack.push(makeV128FromLanes32(out32));
    return { ok: true, next: [s] };
  }
  if (m === "i32x4.shl" || m === "i32x4.shr_u" || m === "i32x4.shr_s") {
    const sh = s.stack.pop(); const a = s.stack.pop();
    if (!a || !sh) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const amt = "(bvand " + sh.expr + " #x0000001f)";
    const la = lanes32Of(a);
    const op = m === "i32x4.shl" ? "bvshl" : m === "i32x4.shr_u" ? "bvlshr" : "bvashr";
    const out32: string[] = [];
    for (let i = 0; i < 4; i++) out32.push("(" + op + " " + (la[i] as string) + " " + amt + ")");
    s.stack.push(makeV128FromLanes32(out32));
    return { ok: true, next: [s] };
  }

  // i8x16.abs, i8x16.neg, i8x16.lt_s (needed to model signed-to-unsigned sign-folding cleanly)
  if (m === "i8x16.abs" || m === "i8x16.neg") {
    const a = s.stack.pop();
    if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const al = lanesOf(a);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      const x = al[i] as string;
      const expr = m === "i8x16.neg"
        ? "(bvneg " + x + ")"
        : "(ite (bvslt " + x + " #x00) (bvneg " + x + ") " + x + ")";
      const sh = shareBySort(s, "(_ BitVec 8)", expr, prefix);
      if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm simd term budget exceeded" };
      out.push(sh);
    }
    s.stack.push(makeV128FromLanes(out));
    return { ok: true, next: [s] };
  }
  if (m === "i8x16.lt_s") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: "i8x16.lt_s underflow" };
    const al = lanesOf(a); const bl = lanesOf(b);
    const out: string[] = [];
    const blOut: string[] = [];
    for (let i = 0; i < 16; i++) {
      const cmp = "(bvslt " + (al[i] as string) + " " + (bl[i] as string) + ")";
      blOut.push(cmp);
      const sh = shareBySort(s, "(_ BitVec 8)", "(ite " + cmp + " #xff #x00)", prefix);
      if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm simd term budget exceeded" };
      out.push(sh);
    }
    s.stack.push(makeV128FromLanes(out, blOut));
    return { ok: true, next: [s] };
  }

  // Opt-in integer Relaxed SIMD (W3C Core 3.0, 11 Dec 2026 CRD §§4.3.5.10, 4.3.6.8-4.3.6.9,
  // post-WebAssembly/spec#2311). Every hardware-dependent corner case is lowered with a fresh
  // unconstrained SMT Boolean choice variable so `unsat` certifies exact parameter-independence
  // across ALL permitted W3C hardware implementations.
  if (m === "i8x16.relaxed_swizzle") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: "i8x16.relaxed_swizzle underflow" };
    const rSwiz = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "swizzle");
    if (rSwiz === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
    const al = lanesOf(a); const bl = lanesOf(b);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      const idx = bl[i] as string;
      // Low 4 bits lookup `a[idx & 15]`
      let maskedLookup = al[15] as string;
      for (let k = 14; k >= 0; k--) {
        maskedLookup = "(ite (= ((_ extract 3 0) " + idx + ") #x" + k.toString(16) + ") " + (al[k] as string) + " " + maskedLookup + ")";
      }
      // idx < 16 -> exact a[idx]; idx >= 128 -> 0; 16 <= idx < 128 -> ite(rSwiz, a[idx & 15], 0)
      const fallback = "(ite (bvuge " + idx + " #x80) #x00 (ite " + rSwiz + " " + maskedLookup + " #x00))";
      let sel = fallback;
      for (let k = 15; k >= 0; k--) {
        sel = "(ite (= " + idx + " " + bv8(k) + ") " + (al[k] as string) + " " + sel + ")";
      }
      const sh = shareBySort(s, "(_ BitVec 8)", sel, prefix);
      if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
      out.push(sh);
    }
    s.stack.push(makeV128FromLanes(out));
    return { ok: true, next: [s] };
  }
  if (
    m === "i8x16.relaxed_laneselect" || m === "i16x8.relaxed_laneselect" ||
    m === "i32x4.relaxed_laneselect" || m === "i64x2.relaxed_laneselect"
  ) {
    const mask = s.stack.pop(); const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b || !mask) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const rSel = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "laneselect");
    if (rSel === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
    const laneBytes = m === "i8x16.relaxed_laneselect" ? 1 : m === "i16x8.relaxed_laneselect" ? 2 : m === "i32x4.relaxed_laneselect" ? 4 : 8;
    const al = lanesOf(a); const bl = lanesOf(b); const ml = lanesOf(mask);
    const out: string[] = [];
    for (let lane = 0; lane < 16 / laneBytes; lane++) {
      const topByte = ml[lane * laneBytes + laneBytes - 1] as string;
      const msbSet = "(= ((_ extract 7 7) " + topByte + ") #b1)";
      for (let bi = 0; bi < laneBytes; bi++) {
        const idx = lane * laneBytes + bi;
        const ai = al[idx] as string; const biVal = bl[idx] as string; const mi = ml[idx] as string;
        const bitwise = "(bvor (bvand " + ai + " " + mi + ") (bvand " + biVal + " (bvnot " + mi + ")))";
        const msb = "(ite " + msbSet + " " + ai + " " + biVal + ")";
        const sh = shareBySort(s, "(_ BitVec 8)", "(ite " + rSel + " " + msb + " " + bitwise + ")", prefix);
        if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
        out.push(sh);
      }
    }
    s.stack.push(makeV128FromLanes(out));
    return { ok: true, next: [s] };
  }
  if (m === "i16x8.relaxed_q15mulr_s") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: "i16x8.relaxed_q15mulr_s underflow" };
    const rQ15 = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "q15mulr");
    if (rQ15 === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
    const a16 = lanes16Of(a); const b16 = lanes16Of(b);
    const out16: string[] = [];
    for (let i = 0; i < 8; i++) {
      const ai = a16[i] as string; const bi = b16[i] as string;
      const bothMin = "(and (= " + ai + " #x8000) (= " + bi + " #x8000))";
      const prod = "(bvashr (bvadd (bvmul ((_ sign_extend 16) " + ai + ") ((_ sign_extend 16) " + bi + ")) #x00004000) #x0000000f)";
      const res = "(ite " + bothMin + " (ite " + rQ15 + " #x8000 #x7fff) ((_ extract 15 0) " + prod + "))";
      const sh = shareBySort(s, "(_ BitVec 16)", res, prefix);
      if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
      out16.push(sh);
    }
    s.stack.push(makeV128FromLanes16(out16));
    return { ok: true, next: [s] };
  }
  if (m === "i16x8.relaxed_dot_i8x16_i7x16_s") {
    const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b) return { ok: false, code: "prove-decode-failed", message: "i16x8.relaxed_dot_i8x16_i7x16_s underflow" };
    const rIdot = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "idot");
    if (rIdot === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
    const al = lanesOf(a); const bl = lanesOf(b);
    const out16: string[] = [];
    for (let i = 0; i < 8; i++) {
      const a0 = "((_ sign_extend 24) " + (al[i * 2] as string) + ")";
      const a1 = "((_ sign_extend 24) " + (al[i * 2 + 1] as string) + ")";
      const b0 = "(ite " + rIdot + " ((_ sign_extend 24) " + (bl[i * 2] as string) + ") ((_ zero_extend 24) " + (bl[i * 2] as string) + "))";
      const b1 = "(ite " + rIdot + " ((_ sign_extend 24) " + (bl[i * 2 + 1] as string) + ") ((_ zero_extend 24) " + (bl[i * 2 + 1] as string) + "))";
      const sum = "(bvadd (bvmul " + a0 + " " + b0 + ") (bvmul " + a1 + " " + b1 + "))";
      const sat = "(ite (bvsgt " + sum + " #x00007fff) #x7fff (ite (bvslt " + sum + " #xffff8000) #x8000 ((_ extract 15 0) " + sum + ")))";
      const sh = shareBySort(s, "(_ BitVec 16)", sat, prefix);
      if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
      out16.push(sh);
    }
    s.stack.push(makeV128FromLanes16(out16));
    return { ok: true, next: [s] };
  }
  if (m === "i32x4.relaxed_dot_i8x16_i7x16_add_s") {
    const c = s.stack.pop(); const b = s.stack.pop(); const a = s.stack.pop();
    if (!a || !b || !c) return { ok: false, code: "prove-decode-failed", message: "i32x4.relaxed_dot_i8x16_i7x16_add_s underflow" };
    // W3C Core 3.0 (11 Dec 2026 CRD §4.3.6.9, post-WebAssembly/spec#2311):
    // 4 combinations (rIdot in {unsigned, signed} x rIdotAdd in {exact-32, sat-i16}).
    const rIdot = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "idot");
    const rIdotAdd = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "idot_add");
    if (rIdot === null || rIdotAdd === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
    const al = lanesOf(a); const bl = lanesOf(b); const c32 = lanes32Of(c);
    const out32: string[] = [];
    for (let i = 0; i < 4; i++) {
      const k = i * 4;
      const a0 = "((_ sign_extend 24) " + (al[k] as string) + ")";
      const a1 = "((_ sign_extend 24) " + (al[k + 1] as string) + ")";
      const a2 = "((_ sign_extend 24) " + (al[k + 2] as string) + ")";
      const a3 = "((_ sign_extend 24) " + (al[k + 3] as string) + ")";
      const b0 = "(ite " + rIdot + " ((_ sign_extend 24) " + (bl[k] as string) + ") ((_ zero_extend 24) " + (bl[k] as string) + "))";
      const b1 = "(ite " + rIdot + " ((_ sign_extend 24) " + (bl[k + 1] as string) + ") ((_ zero_extend 24) " + (bl[k + 1] as string) + "))";
      const b2 = "(ite " + rIdot + " ((_ sign_extend 24) " + (bl[k + 2] as string) + ") ((_ zero_extend 24) " + (bl[k + 2] as string) + "))";
      const b3 = "(ite " + rIdot + " ((_ sign_extend 24) " + (bl[k + 3] as string) + ") ((_ zero_extend 24) " + (bl[k + 3] as string) + "))";
      const p0Raw = shareWasmExpr(s, "i32", "(bvadd (bvmul " + a0 + " " + b0 + ") (bvmul " + a1 + " " + b1 + "))", prefix);
      const p1Raw = shareWasmExpr(s, "i32", "(bvadd (bvmul " + a2 + " " + b2 + ") (bvmul " + a3 + " " + b3 + "))", prefix);
      if (p0Raw === null || p1Raw === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
      const p0Sat = "(ite (bvsgt " + p0Raw + " #x00007fff) #x00007fff (ite (bvslt " + p0Raw + " #xffff8000) #xffff8000 " + p0Raw + "))";
      const p1Sat = "(ite (bvsgt " + p1Raw + " #x00007fff) #x00007fff (ite (bvslt " + p1Raw + " #xffff8000) #xffff8000 " + p1Raw + "))";
      const p0 = "(ite " + rIdotAdd + " " + p0Sat + " " + p0Raw + ")";
      const p1 = "(ite " + rIdotAdd + " " + p1Sat + " " + p1Raw + ")";
      const lane = shareWasmExpr(s, "i32", "(bvadd " + (c32[i] as string) + " (bvadd " + p0 + " " + p1 + "))", prefix);
      if (lane === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
      out32.push(lane);
    }
    s.stack.push(makeV128FromLanes32(out32));
    return { ok: true, next: [s] };
  }

  // Remaining Fixed-Width SIMD128 (0xfd) integer, bitwise, lane, shuffle/swizzle, and memory ops (completing all 178/236 non-FP ops)
  if (ins.opcode === 0xfd) {
    const simdRes = stepWasmSimd128IntegerInsn(ins, {
      stack: s.stack,
      mem: s.mem,
      setMem(nextMem: string): void {
        s.mem = nextMem;
      },
      pushTrapCheck(cond: string): void {
        s.trapChecks.push(cond);
      },
      interferenceHavoc,
      havocMem(): boolean {
        return havocMem(s, prefix, isMemory64) !== null;
      },
      boundsCheck(baseExpr: string, offset: number, offsetHi: number, width: number): string {
        return isMemory64
          ? boundsCheck66(baseExpr, offset, offsetHi, width, memBytes)
          : boundsCheck33(baseExpr, offset, width, memBytes);
      },
      loadBytes(baseExpr: string, offset: number, offsetHi: number, count: number): string[] {
        const bytes = loadLanesN(s.mem, baseExpr, offset, offsetHi, count, isMemory64);
        if (s.mem === "w0_mem" && (count === 4 || count === 8 || count === 16)) {
          const addr = isMemory64
            ? (offset === 0 && offsetHi === 0 ? baseExpr : "(bvadd " + baseExpr + " " + bv64Hex(offset, offsetHi) + ")")
            : (offset === 0 ? baseExpr : "(bvadd " + baseExpr + " " + bv32(offset) + ")");
          recordInitialMemLoad(s, addr, count, packBytesLeCompact(bytes, 0, count), isMemory64);
        }
        return bytes;
      },
      storeBytes(baseExpr: string, offset: number, offsetHi: number, byteExprs: readonly string[]): string {
        return storeLanesN(s.mem, baseExpr, offset, offsetHi, byteExprs, isMemory64);
      },
    });
    if (simdRes.handled) {
      if (simdRes.ok === false) return { ok: false, code: simdRes.code, message: simdRes.message };
      return { ok: true, next: [s] };
    }
  }

  // Opt-in opaque-FP bit-vector mode (`--fp-model opaque-bv`):
  // - Models `f32`/`f64` loads and stores with exact memory bounds and exact byte writes (so
  //   trap-freedom and `frame_outside` span containment hold soundly over all possible FP values).
  // - Models bit-preserving moves/constants/reinterprets/splats/lane-extracts exactly.
  // - Over-approximates non-trapping FP arithmetic, comparisons, and saturating conversions as fresh
  //   unconstrained symbolic bit-vectors (sound for universal `unsat` obligations; refutes any spec
  //   asserting a concrete FP value).
  // - Trapping scalar float-to-int conversions (`i32.trunc_f*`, `i64.trunc_f*`) remain refused.
  if (fpModel === "opaque-bv" || fpModel === "ieee") {
    if (m === "f32.const" && ins.imm.kind === "f32") {
      s.stack.push({ type: "f32", expr: bv32(ins.imm.bits) });
      return { ok: true, next: [s] };
    }
    if (m === "f64.const" && ins.imm.kind === "f64") {
      s.stack.push({ type: "f64", expr: bv64Hex(ins.imm.lo, ins.imm.hi) });
      return { ok: true, next: [s] };
    }
    if ((m === "f32.load" || m === "f64.load") && ins.imm.kind === "memarg") {
      const base = s.stack.pop();
      if (!base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const nb = m === "f32.load" ? 4 : 8;
      if (isMemory64) {
        s.trapChecks.push(boundsCheck66(base.expr, ins.imm.offset, ins.imm.offsetHi, nb, memBytes));
      } else {
        s.trapChecks.push(boundsCheck33(base.expr, ins.imm.offset, nb, memBytes));
      }
      const addr = isMemory64
        ? (ins.imm.offset === 0 && ins.imm.offsetHi === 0 ? base.expr : "(bvadd " + base.expr + " " + bv64Hex(ins.imm.offset, ins.imm.offsetHi) + ")")
        : (ins.imm.offset === 0 ? base.expr : "(bvadd " + base.expr + " " + bv32(ins.imm.offset) + ")");
      if (interferenceHavoc) {
        if (havocMem(s, prefix, isMemory64) === null) {
          return { ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
        }
      }
      const loadedFp = loadMem(s.mem, addr, nb, isMemory64);
      recordInitialMemLoad(s, addr, nb, loadedFp, isMemory64);
      s.stack.push({ type: m === "f32.load" ? "f32" : "f64", expr: loadedFp });
      return { ok: true, next: [s] };
    }
    if ((m === "f32.store" || m === "f64.store") && ins.imm.kind === "memarg") {
      const val = s.stack.pop(); const base = s.stack.pop();
      if (!val || !base) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const nb = m === "f32.store" ? 4 : 8;
      if (isMemory64) {
        s.trapChecks.push(boundsCheck66(base.expr, ins.imm.offset, ins.imm.offsetHi, nb, memBytes));
      } else {
        s.trapChecks.push(boundsCheck33(base.expr, ins.imm.offset, nb, memBytes));
      }
      const addr = isMemory64
        ? (ins.imm.offset === 0 && ins.imm.offsetHi === 0 ? base.expr : "(bvadd " + base.expr + " " + bv64Hex(ins.imm.offset, ins.imm.offsetHi) + ")")
        : (ins.imm.offset === 0 ? base.expr : "(bvadd " + base.expr + " " + bv32(ins.imm.offset) + ")");
      s.mem = storeMem(s.mem, addr, val.expr, nb, isMemory64);
      return { ok: true, next: [s] };
    }
    if (m === "i32.reinterpret_f32" || m === "f32.reinterpret_i32") {
      const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      s.stack.push({ type: m === "i32.reinterpret_f32" ? "i32" : "f32", expr: a.expr });
      return { ok: true, next: [s] };
    }
    if (m === "i64.reinterpret_f64" || m === "f64.reinterpret_i64") {
      const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      s.stack.push({ type: m === "i64.reinterpret_f64" ? "i64" : "f64", expr: a.expr });
      return { ok: true, next: [s] };
    }
    if (m === "f32x4.splat") {
      const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "f32x4.splat underflow" };
      s.stack.push(makeV128FromLanes32([a.expr, a.expr, a.expr, a.expr]));
      return { ok: true, next: [s] };
    }
    if (m === "f64x2.splat") {
      const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: "f64x2.splat underflow" };
      const bs: string[] = [];
      for (let i = 0; i < 8; i++) bs.push("((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + a.expr + ")");
      s.stack.push(makeV128FromLanes([...bs, ...bs]));
      return { ok: true, next: [s] };
    }
    if ((m === "f32x4.extract_lane" || m === "f64x2.extract_lane") && ins.imm.kind === "lane") {
      const a = s.stack.pop(); if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      if (m === "f32x4.extract_lane" && a.lanes32 !== undefined && a.lanes32.length === 4) {
        s.stack.push({ type: "f32", expr: a.lanes32[ins.imm.lane] as string });
        return { ok: true, next: [s] };
      }
      const la = lanesOf(a);
      const nb = m === "f32x4.extract_lane" ? 4 : 8;
      const base = ins.imm.lane * nb;
      const acc = packBytesLeCompact(la, base, nb);
      s.stack.push({ type: nb === 4 ? "f32" : "f64", expr: acc });
      return { ok: true, next: [s] };
    }
    if ((m === "f32x4.replace_lane" || m === "f64x2.replace_lane") && ins.imm.kind === "lane") {
      const v = s.stack.pop(); const a = s.stack.pop();
      if (!v || !a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const la = lanesOf(a).slice();
      const nb = m === "f32x4.replace_lane" ? 4 : 8;
      const base = ins.imm.lane * nb;
      for (let i = 0; i < nb; i++) {
        la[base + i] = "((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + v.expr + ")";
      }
      s.stack.push(makeV128FromLanes(la));
      return { ok: true, next: [s] };
    }
    if (fpModel === "ieee") {
      const fpStep = stepWasmFpInsn(ins, {
        stack: s.stack,
        freshBv: (width, constraint, exact) => {
          if (exact !== true) markWasmOverApproximated(s);
          const declIndex = s.extraDecls.length;
          const sym = freshOpaqueBv(s, prefix, width === 32 ? "(_ BitVec 32)" : "(_ BitVec 64)");
          if (sym === null) return null;
          if (exact !== true) {
            s.sharedNanSyms.push({ symbol: sym, declIndex, sort: width === 32 ? "f32" : "f64" });
          }
          if (constraint !== undefined) {
            const c = constraint(sym);
            if (!chargeWasmChars(s.termBudget, c.length)) return null;
            s.extraAsserts.push(c);
          }
          return sym;
        },
        pushTrapCheck: (cond) => {
          s.trapChecks.push(cond);
        },
        lanesOf,
        makeV128FromLanes,
        makeV128FromLanes32,
      });
      if (fpStep.handled) {
        if (!fpStep.ok) return { ok: false, code: fpStep.code, message: fpStep.message };
        return { ok: true, next: [s] };
      }
      // Parameterized FP model for Relaxed SIMD fused/unfused multiply-add:
      // per site a fresh SMT Bool chooses fused `(fp.fma RNE ...)` vs unfused
      // `(fp.add RNE (fp.mul RNE ...) ...)` IEEE-754 RNE rounding across all lanes.
      if (
        m === "f32x4.relaxed_madd" || m === "f32x4.relaxed_nmadd" ||
        m === "f64x2.relaxed_madd" || m === "f64x2.relaxed_nmadd"
      ) {
        const c = s.stack.pop(); const b = s.stack.pop(); const a = s.stack.pop();
        if (!a || !b || !c) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
        const rFma = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "fma");
        if (rFma === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
        const is32 = m.startsWith("f32x4.");
        const isNeg = m.endsWith("_nmadd");
        const sort = is32 ? "f32" : "f64";
        const laneBytes = is32 ? 4 : 8;
        const laneCount = is32 ? 4 : 2;
        const bvSort = is32 ? "(_ BitVec 32)" : "(_ BitVec 64)";
        const la = is32 && a.lanes32 !== undefined && a.lanes32.length === 4 ? null : lanesOf(a);
        const lb = is32 && b.lanes32 !== undefined && b.lanes32.length === 4 ? null : lanesOf(b);
        const lc = is32 && c.lanes32 !== undefined && c.lanes32.length === 4 ? null : lanesOf(c);
        const outLanes: string[] = [];
        for (let i = 0; i < laneCount; i++) {
          const aBv = la === null ? (a.lanes32![i] as string) : packBytesLeCompact(la, i * laneBytes, laneBytes);
          const bBv = lb === null ? (b.lanes32![i] as string) : packBytesLeCompact(lb, i * laneBytes, laneBytes);
          const cBv = lc === null ? (c.lanes32![i] as string) : packBytesLeCompact(lc, i * laneBytes, laneBytes);
          const aFp = fpFromBvSmt(sort, aBv);
          const bFp = fpFromBvSmt(sort, bBv);
          const cFp = fpFromBvSmt(sort, cBv);
          const fusedFp = isNeg
            ? "(fp.fma RNE (fp.neg " + aFp + ") " + bFp + " " + cFp + ")"
            : "(fp.fma RNE " + aFp + " " + bFp + " " + cFp + ")";
          const unfusedFp = isNeg
            ? "(fp.add RNE (fp.neg (fp.mul RNE " + aFp + " " + bFp + ")) " + cFp + ")"
            : "(fp.add RNE (fp.mul RNE " + aFp + " " + bFp + ") " + cFp + ")";
          const resFp = "(ite " + rFma + " " + fusedFp + " " + unfusedFp + ")";
          markWasmOverApproximated(s);
          const witnessDeclIdx = s.extraDecls.length;
          const witnessSym = freshOpaqueBv(s, prefix, bvSort);
          if (witnessSym === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
          s.sharedNanSyms.push({ symbol: witnessSym, declIndex: witnessDeclIdx, sort });
          const witnessConstraint = fpToBvWitnessConstraint(sort, witnessSym, resFp);
          if (!chargeWasmChars(s.termBudget, witnessConstraint.length)) {
            return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
          }
          s.extraAsserts.push(witnessConstraint);
          outLanes.push(witnessSym);
        }
        if (is32) {
          s.stack.push(makeV128FromLanes32(outLanes));
        } else {
          const outBytes: string[] = [];
          for (let i = 0; i < 2; i++) {
            const lv = outLanes[i] as string;
            for (let bi = 0; bi < 8; bi++) {
              outBytes.push("((_ extract " + String(8 * bi + 7) + " " + String(8 * bi) + ") " + lv + ")");
            }
          }
          s.stack.push(makeV128FromLanes(outBytes));
        }
        return { ok: true, next: [s] };
      }
      // Parameterized FP model for Relaxed SIMD min/max (W3C Wasm Core 3.0 §4.3.5.10):
      // Independent per-lane choice Booleans (`rOrder`, `rNan`) cover x86 minps/maxps (`a < b ? a : b`),
      // Wasm pmin/pmax (`b < a ? b : a`), ARM fminnm/fmaxnm, and IEEE-754 min/max (independent signed-zero
      // selection `-0.0`/`+0.0` and NaN propagation per lane), while agreeing bit-for-bit on all non-NaN,
      // non-opposite-zero lanes.
      if (
        m === "f32x4.relaxed_min" || m === "f32x4.relaxed_max" ||
        m === "f64x2.relaxed_min" || m === "f64x2.relaxed_max"
      ) {
        const b = s.stack.pop(); const a = s.stack.pop();
        if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
        const is32 = m.startsWith("f32x4.");
        const isMin = m.endsWith("_min");
        const sort = is32 ? "f32" : "f64";
        const laneBytes = is32 ? 4 : 8;
        const laneCount = is32 ? 4 : 2;
        const bvSort = is32 ? "(_ BitVec 32)" : "(_ BitVec 64)";
        const cmpOp = isMin ? "fp.lt" : "fp.gt";
        const la = is32 && a.lanes32 !== undefined && a.lanes32.length === 4 ? null : lanesOf(a);
        const lb = is32 && b.lanes32 !== undefined && b.lanes32.length === 4 ? null : lanesOf(b);
        const outLanes: string[] = [];
        for (let i = 0; i < laneCount; i++) {
          const rOrder = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "fminmax");
          const rNan = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "fminmax_nan");
          if (rOrder === null || rNan === null) {
            return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
          }
          const aBv = la === null ? (a.lanes32![i] as string) : packBytesLeCompact(la, i * laneBytes, laneBytes);
          const bBv = lb === null ? (b.lanes32![i] as string) : packBytesLeCompact(lb, i * laneBytes, laneBytes);
          const aFp = fpFromBvSmt(sort, aBv);
          const bFp = fpFromBvSmt(sort, bBv);
          const x86Order = "(ite (" + cmpOp + " " + aFp + " " + bFp + ") " + aBv + " " + bBv + ")";
          const pOrder = "(ite (" + cmpOp + " " + bFp + " " + aFp + ") " + bBv + " " + aBv + ")";
          const ordBv = "(ite " + rOrder + " " + x86Order + " " + pOrder + ")";
          markWasmOverApproximated(s);
          const nanDeclIdx = s.extraDecls.length;
          const nanSym = freshOpaqueBv(s, prefix, bvSort);
          if (nanSym === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
          s.sharedNanSyms.push({ symbol: nanSym, declIndex: nanDeclIdx, sort });
          const nanConstraint = fpNanBvConstraint(sort, nanSym);
          if (!chargeWasmChars(s.termBudget, nanConstraint.length)) {
            return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
          }
          s.extraAsserts.push(nanConstraint);
          const eitherNan = "(or (fp.isNaN " + aFp + ") (fp.isNaN " + bFp + "))";
          const laneBv = "(ite (and " + rNan + " " + eitherNan + ") " + nanSym + " " + ordBv + ")";
          const sh = shareBySort(s, bvSort, laneBv, prefix);
          if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
          outLanes.push(sh);
        }
        if (is32) {
          s.stack.push(makeV128FromLanes32(outLanes));
        } else {
          const outBytes: string[] = [];
          for (let i = 0; i < 2; i++) {
            const lv = outLanes[i] as string;
            for (let bi = 0; bi < 8; bi++) {
              outBytes.push("((_ extract " + String(8 * bi + 7) + " " + String(8 * bi) + ") " + lv + ")");
            }
          }
          s.stack.push(makeV128FromLanes(outBytes));
        }
        return { ok: true, next: [s] };
      }
      // Parameterized FP model for Relaxed SIMD float-to-i32 truncations (W3C Wasm Core 3.0 §4.3.5.10):
      // Independent per-lane choice Booleans choose saturating (`trunc_sat`, ARM fcvtzs/fcvtzu) vs x86
      // indeterminate (`0x80000000` signed / `0xffffffff` unsigned) on NaN or out-of-range lanes; agrees
      // bit-for-bit on all finite in-range lanes (and zeros lanes 2..3 for `f64x2_*_zero`).
      if (
        m === "i32x4.relaxed_trunc_f32x4_s" || m === "i32x4.relaxed_trunc_f32x4_u" ||
        m === "i32x4.relaxed_trunc_f64x2_s_zero" || m === "i32x4.relaxed_trunc_f64x2_u_zero"
      ) {
        const a = s.stack.pop();
        if (!a) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
        const isF32 = m.indexOf("_f32x4_") >= 0;
        const signed = m.endsWith("_s") || m.endsWith("_s_zero");
        const srcSort = isF32 ? "f32" : "f64";
        const laneBytes = isF32 ? 4 : 8;
        const laneCount = isF32 ? 4 : 2;
        const la = isF32 && a.lanes32 !== undefined && a.lanes32.length === 4 ? null : lanesOf(a);
        const outLanes32: string[] = [];
        for (let i = 0; i < laneCount; i++) {
          const rTrunc = freshRelaxedChoice(s, prefix, m, ins.offset, curIdx, "trunc");
          if (rTrunc === null) {
            return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
          }
          const xBv = la === null ? (a.lanes32![i] as string) : packBytesLeCompact(la, i * laneBytes, laneBytes);
          const xFp = fpFromBvSmt(srcSort, xBv);
          let loCheck: string;
          let hiCheck: string;
          let loSat: string;
          let hiSat: string;
          if (isF32 && signed) {
            loCheck = "(fp.lt " + xFp + " " + fpBitsToSmtLit("f32", 0xcf000000, 0) + ")";
            hiCheck = "(fp.geq " + xFp + " " + fpBitsToSmtLit("f32", 0x4f000000, 0) + ")";
            loSat = "#x80000000";
            hiSat = "#x7fffffff";
          } else if (isF32 && !signed) {
            loCheck = "(fp.leq " + xFp + " " + fpBitsToSmtLit("f32", 0xbf800000, 0) + ")";
            hiCheck = "(fp.geq " + xFp + " " + fpBitsToSmtLit("f32", 0x4f800000, 0) + ")";
            loSat = "#x00000000";
            hiSat = "#xffffffff";
          } else if (!isF32 && signed) {
            loCheck = "(fp.leq " + xFp + " " + fpBitsToSmtLit("f64", 0x00200000, 0xc1e00000) + ")";
            hiCheck = "(fp.geq " + xFp + " " + fpBitsToSmtLit("f64", 0x00000000, 0x41e00000) + ")";
            loSat = "#x80000000";
            hiSat = "#x7fffffff";
          } else {
            loCheck = "(fp.leq " + xFp + " " + fpBitsToSmtLit("f64", 0x00000000, 0xbff00000) + ")";
            hiCheck = "(fp.geq " + xFp + " " + fpBitsToSmtLit("f64", 0x00000000, 0x41f00000) + ")";
            loSat = "#x00000000";
            hiSat = "#xffffffff";
          }
          const conv = signed
            ? "((_ fp.to_sbv 32) RTZ " + xFp + ")"
            : "((_ fp.to_ubv 32) RTZ " + xFp + ")";
          const satRes = "(ite (fp.isNaN " + xFp + ") #x00000000 (ite " + loCheck + " " + loSat + " (ite " + hiCheck + " " + hiSat + " " + conv + ")))";
          const indetLit = signed ? "#x80000000" : "#xffffffff";
          const indetRes = "(ite (or (fp.isNaN " + xFp + ") " + loCheck + " " + hiCheck + ") " + indetLit + " " + conv + ")";
          const laneBv = "(ite " + rTrunc + " " + indetRes + " " + satRes + ")";
          const sh = shareBySort(s, "(_ BitVec 32)", laneBv, prefix);
          if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm relaxed-simd term budget exceeded" };
          outLanes32.push(sh);
        }
        if (!isF32) {
          outLanes32.push("#x00000000", "#x00000000");
        }
        s.stack.push(makeV128FromLanes32(outLanes32));
        return { ok: true, next: [s] };
      }
      // `stepWasmFpInsn` and the parameterized relaxed madd/nmadd/min/max/trunc models above handle
      // every FP instruction ieee models, so `handled:false` means the opcode is either
      // (a) a non-FP instruction (call, integer, memory, control flow, ...) that must
      // fall through to the general dispatch below, or (b) an FP opcode ieee refuses
      // to model. Detect FP opcodes by their `f32`/`f64` name
      // prefix; only those get the "unsupported under ieee" error, so `call` still
      // reaches the callee-summary dispatch below.
      if (m.includes("f32") || m.includes("f64")) {
        return {
          ok: false,
          code: "prove-unmodeled-insn",
          message: `unsupported wasm instruction '${m}' under --fp-model ieee at offset 0x${ins.offset.toString(16)}`,
        };
      }
    }
    // Non-trapping scalar FP unary & conversions returning f32 / f64 / i32 / i64
    if (
      m === "f32.abs" || m === "f32.neg" || m === "f32.ceil" || m === "f32.floor" ||
      m === "f32.trunc" || m === "f32.nearest" || m === "f32.sqrt" ||
      m === "f32.demote_f64" || m === "f32.convert_i32_s" || m === "f32.convert_i32_u" ||
      m === "f32.convert_i64_s" || m === "f32.convert_i64_u"
    ) {
      if (!s.stack.pop()) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const sym = freshOpaqueBv(s, prefix, "(_ BitVec 32)");
      if (sym === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push({ type: "f32", expr: sym });
      return { ok: true, next: [s] };
    }
    if (
      m === "f64.abs" || m === "f64.neg" || m === "f64.ceil" || m === "f64.floor" ||
      m === "f64.trunc" || m === "f64.nearest" || m === "f64.sqrt" ||
      m === "f64.promote_f32" || m === "f64.convert_i32_s" || m === "f64.convert_i32_u" ||
      m === "f64.convert_i64_s" || m === "f64.convert_i64_u"
    ) {
      if (!s.stack.pop()) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const sym = freshOpaqueBv(s, prefix, "(_ BitVec 64)");
      if (sym === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push({ type: "f64", expr: sym });
      return { ok: true, next: [s] };
    }
    if (m === "i32.trunc_sat_f32_s" || m === "i32.trunc_sat_f32_u" || m === "i32.trunc_sat_f64_s" || m === "i32.trunc_sat_f64_u") {
      if (!s.stack.pop()) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const sym = freshOpaqueBv(s, prefix, "(_ BitVec 32)");
      if (sym === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push({ type: "i32", expr: sym });
      return { ok: true, next: [s] };
    }
    if (m === "i64.trunc_sat_f32_s" || m === "i64.trunc_sat_f32_u" || m === "i64.trunc_sat_f64_s" || m === "i64.trunc_sat_f64_u") {
      if (!s.stack.pop()) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const sym = freshOpaqueBv(s, prefix, "(_ BitVec 64)");
      if (sym === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push({ type: "i64", expr: sym });
      return { ok: true, next: [s] };
    }
    // Non-trapping scalar FP binary arithmetic
    if (
      m === "f32.add" || m === "f32.sub" || m === "f32.mul" || m === "f32.div" ||
      m === "f32.min" || m === "f32.max" || m === "f32.copysign"
    ) {
      const b = s.stack.pop(); const a = s.stack.pop();
      if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const sym = freshOpaqueBv(s, prefix, "(_ BitVec 32)");
      if (sym === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push({ type: "f32", expr: sym });
      return { ok: true, next: [s] };
    }
    if (
      m === "f64.add" || m === "f64.sub" || m === "f64.mul" || m === "f64.div" ||
      m === "f64.min" || m === "f64.max" || m === "f64.copysign"
    ) {
      const b = s.stack.pop(); const a = s.stack.pop();
      if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const sym = freshOpaqueBv(s, prefix, "(_ BitVec 64)");
      if (sym === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push({ type: "f64", expr: sym });
      return { ok: true, next: [s] };
    }
    // Non-trapping scalar FP comparisons -> opaque 0/1 i32
    if (
      m === "f32.eq" || m === "f32.ne" || m === "f32.lt" || m === "f32.gt" || m === "f32.le" || m === "f32.ge" ||
      m === "f64.eq" || m === "f64.ne" || m === "f64.lt" || m === "f64.gt" || m === "f64.le" || m === "f64.ge"
    ) {
      const b = s.stack.pop(); const a = s.stack.pop();
      if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const sym = freshOpaqueBv(s, prefix, "Bool");
      if (sym === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push({ type: "i32", expr: "(ite " + sym + " #x00000001 #x00000000)" });
      return { ok: true, next: [s] };
    }
    // Non-trapping FP SIMD128 unary & saturating conversions
    if (
      m === "f32x4.abs" || m === "f32x4.neg" || m === "f32x4.sqrt" ||
      m === "f32x4.ceil" || m === "f32x4.floor" || m === "f32x4.trunc" || m === "f32x4.nearest" ||
      m === "f64x2.abs" || m === "f64x2.neg" || m === "f64x2.sqrt" ||
      m === "f64x2.ceil" || m === "f64x2.floor" || m === "f64x2.trunc" || m === "f64x2.nearest" ||
      m === "i32x4.trunc_sat_f32x4_s" || m === "i32x4.trunc_sat_f32x4_u" ||
      m === "f32x4.convert_i32x4_s" || m === "f32x4.convert_i32x4_u" ||
      m === "i32x4.trunc_sat_f64x2_s_zero" || m === "i32x4.trunc_sat_f64x2_u_zero" ||
      m === "f64x2.convert_low_i32x4_s" || m === "f64x2.convert_low_i32x4_u" ||
      m === "f32x4.demote_f64x2_zero" || m === "f64x2.promote_low_f32x4" ||
      m === "i32x4.relaxed_trunc_f32x4_s" || m === "i32x4.relaxed_trunc_f32x4_u" ||
      m === "i32x4.relaxed_trunc_f64x2_s_zero" || m === "i32x4.relaxed_trunc_f64x2_u_zero"
    ) {
      if (!s.stack.pop()) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const ov = makeOpaqueV128(s, prefix);
      if (ov === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push(ov);
      return { ok: true, next: [s] };
    }
    // Non-trapping FP SIMD128 binary arithmetic & lane comparisons
    if (
      m === "f32x4.add" || m === "f32x4.sub" || m === "f32x4.mul" || m === "f32x4.div" ||
      m === "f32x4.min" || m === "f32x4.max" || m === "f32x4.pmin" || m === "f32x4.pmax" ||
      m === "f32x4.eq" || m === "f32x4.ne" || m === "f32x4.lt" || m === "f32x4.gt" || m === "f32x4.le" || m === "f32x4.ge" ||
      m === "f64x2.add" || m === "f64x2.sub" || m === "f64x2.mul" || m === "f64x2.div" ||
      m === "f64x2.min" || m === "f64x2.max" || m === "f64x2.pmin" || m === "f64x2.pmax" ||
      m === "f64x2.eq" || m === "f64x2.ne" || m === "f64x2.lt" || m === "f64x2.gt" || m === "f64x2.le" || m === "f64x2.ge" ||
      m === "f32x4.relaxed_min" || m === "f32x4.relaxed_max" || m === "f64x2.relaxed_min" || m === "f64x2.relaxed_max"
    ) {
      const b = s.stack.pop(); const a = s.stack.pop();
      if (!a || !b) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const ov = makeOpaqueV128(s, prefix);
      if (ov === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push(ov);
      return { ok: true, next: [s] };
    }
    // Non-trapping FP Relaxed SIMD ternary fused/unfused multiply-add (opaque-bv only)
    if (
      m === "f32x4.relaxed_madd" || m === "f32x4.relaxed_nmadd" ||
      m === "f64x2.relaxed_madd" || m === "f64x2.relaxed_nmadd"
    ) {
      const c = s.stack.pop(); const b = s.stack.pop(); const a = s.stack.pop();
      if (!a || !b || !c) return { ok: false, code: "prove-decode-failed", message: `${m} underflow` };
      const ov = makeOpaqueV128(s, prefix);
      if (ov === null) return { ok: false, code: "prove-term-budget", message: "wasm opaque-fp term budget exceeded" };
      s.stack.push(ov);
      return { ok: true, next: [s] };
    }
  }

  if (m === "call" && ins.imm.kind === "u32") {
    const targetIdx = ins.imm.value;
    const summary = wasmCallees !== null ? wasmCallees.get(targetIdx) : undefined;
    if (summary === undefined) {
      return {
        ok: false,
        code: "prove-unmodeled-insn",
        message: `unmodeled wasm32 instruction 'call' (func ${String(targetIdx)} has no --callee summary) at insn index ${String(curIdx)}`,
      };
    }
    markWasmOverApproximated(s);
    const arity = summary.paramTypes.length;
    if (s.stack.length < arity) {
      return { ok: false, code: "prove-decode-failed", message: `call ${String(targetIdx)} stack underflow` };
    }
    const args: StackVal[] = new Array<StackVal>(arity);
    for (let ai = arity - 1; ai >= 0; ai--) {
      const popped = s.stack.pop() as StackVal;
      if (popped.type !== summary.paramTypes[ai]) {
        return {
          ok: false,
          code: "prove-decode-failed",
          message: `call ${String(targetIdx)} arg ${String(ai)} type mismatch: expected ${summary.paramTypes[ai] as string}, got ${popped.type}`,
        };
      }
      if (popped.type === "v128" && popped.expr.length === 0) {
        const packed = shareBySort(s, "(_ BitVec 128)", v128BvExpr(popped), prefix);
        if (packed === null) {
          return { ok: false, code: "prove-term-budget", message: `term budget exceeded materializing v128 arg ${String(ai)} for call ${String(targetIdx)}` };
        }
        args[ai] = { ...popped, expr: packed };
      } else {
        args[ai] = popped;
      }
    }
    const preCallMem = s.mem;
    const callSeq = s.nextFillId;
    s.nextFillId += 1;
    const callTag = prefix + "_call" + String(callSeq);

    const cParamBindings = new Map<string, string>();
    for (let i = 0; i < summary.paramBindings.length; i++) {
      const pb = summary.paramBindings[i] as { param: string; loc: string };
      if (pb.loc.startsWith("local")) {
        const lIdx = Number(pb.loc.slice(5));
        if (!Number.isSafeInteger(lIdx) || lIdx < 0 || lIdx >= args.length) {
          return {
            ok: false,
            code: "prove-lower-error",
            message: `call ${String(targetIdx)} param '${pb.param}' binding '${pb.loc}' exceeds callee arity ${String(args.length)}`,
          };
        }
      }
      cParamBindings.set(pb.param, pb.loc);
    }
    const cRetBindings = new Map<string, string>();
    for (let i = 0; i < summary.retBindings.length; i++) {
      const rb = summary.retBindings[i] as { result: string; loc: string };
      if (!/^ret[0-9]+$/.test(rb.loc)) {
        return {
          ok: false,
          code: "prove-lower-error",
          message: `call ${String(targetIdx)} result '${rb.result}' binding '${rb.loc}' must reference ret0..retN, not a local`,
        };
      }
      cRetBindings.set(rb.result, rb.loc);
    }

    // Finding 4: isolate callee frame strictly from caller locals so callee expressions can
    // never read or alias caller locals.
    const calleeFrameState: WasmSymState = {
      loc: { kind: "returned" },
      locals: args.slice(),
      stack: [],
      frames: [],
      mem: preCallMem,
      path: [],
      extraDecls: [],
      extraAsserts: [],
      trapChecks: [],
      visitedInsns: [],
      takenArms: [],
      armPrefixes: [],
      selectArms: [],
      approxArms: [],
      branchTrace: [],
      selectConds: [],
      relaxedChoices: [],
      sharedNanSyms: [],
      initialMemLoads: [],
      overApproximated: false,
      exactSnapshot: null,
      returned: null,
      nextFillId: 0,
      termBudget: s.termBudget,
      termCache: new Map<string, string>(),
    };

    const callSpanDecls: string[] = [];
    const callSpanAsserts: string[] = [];
    const callPreObls: string[] = [];
    const callCtx: WasmLowerCtx = {
      spec: summary.spec,
      isMemory64,
      entryLocals: args,
      entryMem: preCallMem,
      memBytes,
      curState: calleeFrameState,
      paramBindings: cParamBindings,
      retBindings: cRetBindings,
      retExprs: new Map<string, SpecExpr>(),
      letTerms: new Map<string, string>(),
      vars: new Map<string, string>(),
      quantAddrs: new Map<string, string>(),
      activeQuants: [],
      guardConds: [],
      nextQuantId: { n: callSeq * 1024 },
      quantPrefix: "call" + String(callSeq) + "_",
      accTerm: null,
      elemTerm: null,
      foldFnNames: new Map<string, string>(),
      divNonZeroObligations: callPreObls,
      termBudget: s.termBudget,
      spanDecls: callSpanDecls,
      spanAsserts: callSpanAsserts,
      spanTermCache: new Map<string, string>(),
      ptrSpanCache: new Map<string, { term: string; okSym: string | null }>(),
      nextSpanId: { n: 0 },
      spanIdPrefix: callTag + "_",
      conditionalPostHavoc: null,
    };

    // Lower callee pointer parameter span expressions & lets
    for (let i = 0; i < summary.spec.params.length; i++) {
      const p = summary.spec.params[i] as SpecParam;
      if (p.kind === "ptr" && p.spanExpr !== null) {
        const memo = resolveMemoizedPtrSpan(p, callCtx);
        if (memo === null) {
          return { ok: false, code: "prove-term-budget", message: `term budget exceeded lowering callee ${String(targetIdx)} param '${p.name}'` };
        }
      }
    }
    for (let i = 0; i < summary.spec.lets.length; i++) {
      const l = summary.spec.lets[i] as (typeof summary.spec.lets)[number];
      const lt = lowerWasmExpr(l.expr, callCtx);
      if (lt === null) {
        return { ok: false, code: "prove-lower-error", message: `cannot lower callee ${String(targetIdx)} let '${l.name}'` };
      }
      const letSym = callTag + "_let_" + String(i);
      const decl = "(declare-const " + letSym + " " + smtSortOf(l.sort) + ")";
      const eq = "(= " + letSym + " " + lt + ")";
      if (!chargeWasmChars(s.termBudget, decl.length + eq.length)) {
        return { ok: false, code: "prove-term-budget", message: `term budget exceeded lowering callee ${String(targetIdx)} let` };
      }
      callSpanDecls.push(decl);
      callSpanAsserts.push(eq);
      callCtx.letTerms.set(l.name, letSym);
    }

    // Finding 5: lower callee requires BEFORE post-call memory/return/ensures and record a
    // dedicated pre-call VC snapshot containing ONLY pre-call assertions (zero postconditions of this call).
    const preCallReqs: string[] = [];
    for (let i = 0; i < summary.spec.requires.length; i++) {
      const req = lowerWasmExpr(summary.spec.requires[i] as SpecExpr, callCtx);
      if (req === null) {
        return { ok: false, code: "prove-lower-error", message: `cannot lower callee ${String(targetIdx)} requires[${String(i)}]` };
      }
      if (!chargeWasmChars(s.termBudget, req.length)) {
        return { ok: false, code: "prove-term-budget", message: `term budget exceeded lowering callee ${String(targetIdx)} requires` };
      }
      preCallReqs.push(req);
    }
    // Ranked self-recursion (Floyd 1967 / Hoare 1971): prove strict well-founded BV decrease
    // `calleeRank < callerEntryRank` on unsigned 64-bit bitvectors before assuming recursive ensures.
    if (
      summary.recursiveRanking !== undefined &&
      summary.recursiveRanking !== null &&
      summary.callerEntryRankSym !== undefined &&
      summary.callerEntryRankSym !== null
    ) {
      const rawCalleeRank = lowerWasmExpr(summary.recursiveRanking, callCtx);
      if (rawCalleeRank === null) {
        return { ok: false, code: "prove-lower-error", message: `cannot lower recursive ranking for call ${String(targetIdx)}` };
      }
      const rankSort = exprSort(summary.recursiveRanking, summary.spec);
      const calleeRank64 = coerceBv(rawCalleeRank, sortWidth(rankSort), 64);
      const decObl = "(bvult " + calleeRank64 + " " + summary.callerEntryRankSym + ")";
      if (!chargeWasmChars(s.termBudget, decObl.length)) {
        return { ok: false, code: "prove-term-budget", message: `term budget exceeded lowering recursive ranking for call ${String(targetIdx)}` };
      }
      preCallReqs.push(decObl);
    }
    const allPreReqs = callPreObls.concat(preCallReqs);
    if (allPreReqs.length > 0) {
      if (s.callPrecondChecks === undefined) s.callPrecondChecks = [];
      s.callPrecondChecks.push({
        tag: "call" + String(callSeq) + "_f" + String(targetIdx),
        decls: s.extraDecls.concat(callSpanDecls, calleeFrameState.extraDecls),
        asserts: s.extraAsserts.concat(callSpanAsserts, calleeFrameState.extraAsserts),
        path: s.path.slice(),
        reqs: allPreReqs,
      });
    }

    // Determine memory effect & allocate return value symbol(s) (supporting 0, 1, or multi-value results)
    let calleePreservesMem = false;
    for (let i = 0; i < summary.spec.ensures.length; i++) {
      if ((summary.spec.ensures[i] as SpecExpr).op === "mem_unchanged_all") {
        calleePreservesMem = true;
        break;
      }
    }
    const memSort = isMemory64 ? "(Array (_ BitVec 64) (_ BitVec 8))" : "(Array (_ BitVec 32) (_ BitVec 8))";
    if (!calleePreservesMem) {
      const postMemSym = callTag + "_mem";
      const memDecl = "(declare-const " + postMemSym + " " + memSort + ")";
      if (!chargeWasmChars(s.termBudget, memDecl.length)) {
        return { ok: false, code: "prove-term-budget", message: `term budget exceeded declaring callee ${String(targetIdx)} post-memory` };
      }
      s.extraDecls.push(memDecl);
      s.mem = postMemSym;
      calleeFrameState.mem = postMemSym;
    }

    const retVals: StackVal[] = [];
    for (let ri = 0; ri < summary.resultTypes.length; ri++) {
      const rt = summary.resultTypes[ri] as WasmSymType;
      const retSym = summary.resultTypes.length === 1 ? callTag + "_ret" : callTag + "_ret" + String(ri);
      const retDecl = "(declare-const " + retSym + " " + smtSortOfWasm(rt) + ")";
      if (!chargeWasmChars(s.termBudget, retDecl.length)) {
        return { ok: false, code: "prove-term-budget", message: `term budget exceeded declaring callee ${String(targetIdx)} return ${String(ri)}` };
      }
      s.extraDecls.push(retDecl);
      retVals.push({ type: rt, expr: retSym });
    }

    // Lower callee ensures against isolated post-call callee frame (preMem -> postMem, returned -> retVals)
    calleeFrameState.returned = retVals.length > 0 ? (retVals[0] as StackVal) : null;
    calleeFrameState.returnedValues = retVals;
    const postObls: string[] = [];
    callCtx.divNonZeroObligations = postObls;
    const ensAsserts: string[] = [];
    for (let i = 0; i < summary.spec.ensures.length; i++) {
      const ens = lowerWasmExpr(summary.spec.ensures[i] as SpecExpr, callCtx);
      if (ens === null) {
        return { ok: false, code: "prove-lower-error", message: `cannot lower callee ${String(targetIdx)} ensures[${String(i)}]` };
      }
      if (!chargeWasmChars(s.termBudget, ens.length)) {
        return { ok: false, code: "prove-term-budget", message: `term budget exceeded lowering callee ${String(targetIdx)} ensures` };
      }
      ensAsserts.push(ens);
    }

    for (let i = 0; i < callSpanDecls.length; i++) s.extraDecls.push(callSpanDecls[i] as string);
    for (let i = 0; i < callSpanAsserts.length; i++) s.extraAsserts.push(callSpanAsserts[i] as string);
    // The callee FP lowering pushes fresh NaN/byte declarations and assertions into
    // `calleeFrameState.extraDecls`/`extraAsserts` (via `curState`). Those are separate from
    // the caller's propagatable `callSpanDecls`/`callSpanAsserts`, so forward them into the
    // caller query too; otherwise the caller's SMT query references undeclared NaN symbols
    // (a valid caller proof then fails to parse).
    for (let i = 0; i < calleeFrameState.extraDecls.length; i++) s.extraDecls.push(calleeFrameState.extraDecls[i] as string);
    for (let i = 0; i < calleeFrameState.extraAsserts.length; i++) s.extraAsserts.push(calleeFrameState.extraAsserts[i] as string);
    for (let i = 0; i < postObls.length; i++) s.trapChecks.push(postObls[i] as string);
    // Assume callee postconditions ONLY under the call's preconditions.
    const reqGuard =
      allPreReqs.length === 0
        ? null
        : allPreReqs.length === 1
          ? (allPreReqs[0] as string)
          : "(and " + allPreReqs.join(" ") + ")";
    for (let i = 0; i < ensAsserts.length; i++) {
      const ea = ensAsserts[i] as string;
      s.extraAsserts.push(reqGuard !== null ? "(=> " + reqGuard + " " + ea + ")" : ea);
    }
    // Soundness: a callee may mutate any mutable global; havoc tracked mutable globals post-call.
    if (s.globals !== undefined && s.globals.size > 0) {
      for (const [gIdx] of s.globals.entries()) {
        const ge = modGlobals[gIdx];
        if (ge !== undefined && ge.mutable && ge.symType !== null) {
          const freshG = freshOpaqueBv(s, prefix + "_cg" + String(gIdx), smtSortOfWasm(ge.symType));
          if (freshG === null) {
            return { ok: false, code: "prove-term-budget", message: "wasm callee global havoc term budget exceeded" };
          }
          s.globals.set(gIdx, { type: ge.symType, expr: freshG });
        }
      }
    }
    for (let ri = 0; ri < retVals.length; ri++) {
      s.stack.push(retVals[ri] as StackVal);
    }
    return { ok: true, next: [s] };
  }

  return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled wasm32 instruction '${m}' at insn index ${String(curIdx)}` };
}

type WasmConditionalPostHavoc = {
  readonly ownership: WasmOwnershipSpec;
  readonly tidExpr: string | null;
  readonly tidIsI64: boolean;
  readonly havocMem: string;
  readonly paramExprs: readonly (string | null)[];
};

type WasmLowerCtx = {
  spec: RoutineSpec;
  isMemory64: boolean;
  entryLocals: StackVal[];
  entryMem: string;
  memBytes: U65;
  curState: WasmSymState;
  paramBindings: Map<string, string>;
  retBindings: Map<string, string>;
  retExprs: Map<string, SpecExpr>;
  letTerms: Map<string, string>;
  vars: Map<string, string>;
  quantAddrs: Map<string, string>;
  activeQuants: { smtVar: string; smtSort: string; inRange: string }[];
  guardConds: string[];
  nextQuantId: { n: number };
  /**
   * Per-context qualifier prefix applied to every quantified/NaN helper symbol this ctx names
   * (`fa_`, `ma_`, `spec_fpnan_`). Empty for a caller frame; `call<seq>_` for a callee frame so
   * a callee's FP NaN placeholders (and quant symbols) can never share names with the caller's or
   * with another callee's once their declarations are merged into the caller SMT query.
   */
  quantPrefix: string;
  accTerm: string | null;
  elemTerm: string | null;
  elem2Term?: string | null;
  idxTerm?: string | null;
  accSort?: SpecSort | null;
  elemSort?: SpecSort | null;
  foldFnNames: Map<string, string>;
  divNonZeroObligations: string[];
  termBudget: { remaining: number };
  spanDecls: string[];
  spanAsserts: string[];
  spanTermCache: Map<string, string>;
  seenLoads?: Set<string>;
  ptrSpanCache: Map<string, { term: string; okSym: string | null }>;
  nextSpanId: { n: number };
  spanIdPrefix?: string;
  conditionalPostHavoc: WasmConditionalPostHavoc | null;
};

function selectPostByte(
  mem: string,
  byteAddr: string,
  isMemory64: boolean,
  postHavoc: WasmConditionalPostHavoc | null,
): string {
  if (postHavoc === null) return `(select ${mem} ${byteAddr})`;
  const keepCond = buildOwnedOrReadOnlyByteCond(
    byteAddr,
    postHavoc.ownership,
    postHavoc.tidExpr,
    postHavoc.tidIsI64,
    isMemory64,
    postHavoc.paramExprs,
  );
  if (keepCond === "false") return `(select ${postHavoc.havocMem} ${byteAddr})`;
  return `(ite ${keepCond} (select ${mem} ${byteAddr}) (select ${postHavoc.havocMem} ${byteAddr}))`;
}

function loadMemPostAware(
  mem: string,
  addr: string,
  width: number,
  isMemory64: boolean,
  postHavoc: WasmConditionalPostHavoc | null,
): string {
  if (postHavoc === null) return loadMem(mem, addr, width, isMemory64);
  if (width === 1) return selectPostByte(mem, addr, isMemory64, postHavoc);
  const parts: string[] = [];
  for (let i = width - 1; i >= 0; i--) {
    const byteAddr =
      i === 0
        ? addr
        : isMemory64
          ? `(bvadd ${addr} ${bv64Hex(i, 0)})`
          : `(bvadd ${addr} ${bv32(i)})`;
    parts.push(selectPostByte(mem, byteAddr, isMemory64, postHavoc));
  }
  return `(concat ${parts.join(" ")})`;
}

export function parseCanonicalWasmLocalIndex(locName: string): number | null {
  if (!locName.startsWith("local")) return null;
  const rest = locName.slice(5);
  if (rest.length === 0 || !/^(?:0|[1-9][0-9]*)$/.test(rest)) return null;
  const idx = Number(rest);
  if (!Number.isSafeInteger(idx) || idx < 0 || idx >= MAX_LOCALS) return null;
  return idx;
}

function quantAddrKey(ptrName: string, varName: string): string {
  return String(ptrName.length) + ":" + ptrName + ":" + varName;
}

function bv65Int(n: number): string {
  return "((_ zero_extend 1) " + bv64Int(n) + ")";
}

function bv66Int(n: number): string {
  return "((_ zero_extend 2) " + bv64Int(n) + ")";
}

function wrapObligationWithContext(pred: string, ctx: WasmLowerCtx): string | null {
  if (!chargeWasmChars(ctx.termBudget, pred.length)) return null;
  let out = pred;
  if (ctx.guardConds.length > 0) {
    let gLen = 6;
    for (let i = 0; i < ctx.guardConds.length; i++) gLen += (ctx.guardConds[i] as string).length + 1;
    if (!chargeWasmChars(ctx.termBudget, gLen + out.length + 6)) return null;
    const g = ctx.guardConds.length === 1 ? (ctx.guardConds[0] as string) : "(and " + ctx.guardConds.join(" ") + ")";
    out = "(=> " + g + " " + out + ")";
  }
  for (let i = ctx.activeQuants.length - 1; i >= 0; i--) {
    const q = ctx.activeQuants[i] as { smtVar: string; smtSort: string; inRange: string };
    const extra = q.smtVar.length + q.smtSort.length + q.inRange.length + out.length + 24;
    if (!chargeWasmChars(ctx.termBudget, extra)) return null;
    out = "(forall ((" + q.smtVar + " " + q.smtSort + ")) (=> " + q.inRange + " " + out + "))";
  }
  return out;
}

function findParam(spec: RoutineSpec, name: string): SpecParam | null {
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.name === name) return p;
  }
  return null;
}

function findResult(spec: RoutineSpec, name: string): SpecResult | null {
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    if (r.name === name) return r;
  }
  return null;
}

function sortWidth(s: SpecSort): number {
  if (s === "u8") return 8;
  if (s === "u16") return 16;
  if (s === "u32" || s === "f32") return 32;
  if (s === "u64" || s === "f64") return 64;
  if (s === "u65") return 65;
  if (s === "u128" || s === "v128" || s === "vec4f" || s === "vec2d") return 128;
  throw new Error(`sortWidth: unsupported non-bitvector sort '${String(s)}'`);
}

function smtSortOf(s: SpecSort): string {
  return s === "bool" ? "Bool" : "(_ BitVec " + String(sortWidth(s)) + ")";
}

function coerceBv(term: string, fromW: number, toW: number): string {
  if (fromW === toW) return term;
  if (fromW < toW) return "((_ zero_extend " + String(toW - fromW) + ") " + term + ")";
  return "((_ extract " + String(toW - 1) + " 0) " + term + ")";
}

export function parseWasmU32Hex(raw: string): number | null {
  if (!/^0x[0-9a-fA-F]+$/.test(raw)) return null;
  let digits = raw.slice(2);
  let i = 0;
  while (i < digits.length && digits.charCodeAt(i) === 0x30) i += 1;
  digits = digits.slice(i);
  if (digits.length > 8) return null;
  if (digits.length === 0) return 0;
  const n = parseInt(digits, 16);
  return Number.isSafeInteger(n) && n >= 0 && n <= 0xffffffff ? n : null;
}

export function parseWasmU64Hex(raw: string): { lo: number; hi: number } | null {
  if (!/^0x[0-9a-fA-F]+$/.test(raw)) return null;
  let digits = raw.slice(2);
  let i = 0;
  while (i < digits.length && digits.charCodeAt(i) === 0x30) i += 1;
  digits = digits.slice(i);
  if (digits.length > 16) return null;
  if (digits.length === 0) return { lo: 0, hi: 0 };
  const loStr = digits.length > 8 ? digits.slice(digits.length - 8) : digits;
  const hiStr = digits.length > 8 ? digits.slice(0, digits.length - 8) : "0";
  const lo = parseInt(loStr, 16);
  const hi = parseInt(hiStr, 16);
  if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi)) return null;
  return { lo: lo >>> 0, hi: hi >>> 0 };
}

function bv128Int(n: number): string {
  return "((_ zero_extend 64) " + bv64Int(n) + ")";
}

function internSpanTerm(ctx: WasmLowerCtx, smtSort: string, expr: string, prefix: string): string | null {
  const key = smtSort + ":" + expr;
  const hit = ctx.spanTermCache.get(key);
  if (hit !== undefined) return hit;
  const sym = (ctx.spanIdPrefix ?? "") + prefix + "_" + String(ctx.nextSpanId.n);
  ctx.nextSpanId.n += 1;
  const decl = "(declare-const " + sym + " " + smtSort + ")";
  const eq = "(= " + sym + " " + expr + ")";
  if (!chargeWasmChars(ctx.termBudget, decl.length + eq.length)) return null;
  ctx.spanDecls.push(decl);
  ctx.spanAsserts.push(eq);
  ctx.spanTermCache.set(key, sym);
  return sym;
}

/**
 * Security Review Finding 1 (at 41ae2c52) + MED DoS Finding (at 8dd3fc88):
 * encode arbitrary arithmetic `SpecSpanExpr` (`const`, `param`, `add`, `sub`, `mul`)
 * in exact 128-bit unsigned arithmetic with non-underflow/safe-integer definedness checks
 * matching `evalSpanExpr` in `eval.ts`, hash-consing every subterm (`wspan_N`) and
 * charging the shared `ctx.termBudget` before allocating so deep or repeated spans stay O(N)
 * and fail closed on `prove-term-budget` before allocating unbounded memory.
 */
function lowerSpanExpr128(
  expr: SpecSpanExpr,
  ctx: WasmLowerCtx,
  checks: string[],
  nodeMemo: Map<SpecSpanExpr, string>,
): string | null {
  if (!chargeWasmChars(ctx.termBudget, 16)) return null;
  const memoHit = nodeMemo.get(expr);
  if (memoHit !== undefined) return memoHit;
  if (expr.op === "const") {
    if (!Number.isSafeInteger(expr.value) || expr.value < 0) return null;
    const lit = bv128Int(expr.value);
    if (!chargeWasmChars(ctx.termBudget, lit.length)) return null;
    nodeMemo.set(expr, lit);
    return lit;
  }
  if (expr.op === "param") {
    const p = findParam(ctx.spec, expr.name);
    if (p === null || p.kind !== "int") return null;
    const b = ctx.paramBindings.get(expr.name);
    if (b === undefined) return null;
    const val64 = readLocalAs(ctx.entryLocals, b, "u64");
    if (val64 === null) return null;
    const sym = internSpanTerm(ctx, "(_ BitVec 128)", "((_ zero_extend 64) " + val64 + ")", "wspan");
    if (sym === null) return null;
    const chk = "(bvule " + sym + " " + bv128Int(Number.MAX_SAFE_INTEGER) + ")";
    if (!chargeWasmChars(ctx.termBudget, chk.length)) return null;
    checks.push(chk);
    nodeMemo.set(expr, sym);
    return sym;
  }
  const a = lowerSpanExpr128(expr.a, ctx, checks, nodeMemo);
  if (a === null) return null;
  const b = lowerSpanExpr128(expr.b, ctx, checks, nodeMemo);
  if (b === null) return null;
  if (expr.op === "add") {
    const sum = internSpanTerm(ctx, "(_ BitVec 128)", "(bvadd " + a + " " + b + ")", "wspan");
    if (sum === null) return null;
    const c1 = "(bvuge " + sum + " " + a + ")";
    const c2 = "(bvule " + sum + " " + bv128Int(Number.MAX_SAFE_INTEGER) + ")";
    if (!chargeWasmChars(ctx.termBudget, c1.length + c2.length)) return null;
    checks.push(c1, c2);
    nodeMemo.set(expr, sum);
    return sum;
  }
  if (expr.op === "sub") {
    const c1 = "(bvuge " + a + " " + b + ")";
    const diff = internSpanTerm(ctx, "(_ BitVec 128)", "(bvsub " + a + " " + b + ")", "wspan");
    if (diff === null) return null;
    const c2 = "(bvule " + diff + " " + bv128Int(Number.MAX_SAFE_INTEGER) + ")";
    if (!chargeWasmChars(ctx.termBudget, c1.length + c2.length)) return null;
    checks.push(c1, c2);
    nodeMemo.set(expr, diff);
    return diff;
  }
  // Both a and b are already proven <= MAX_SAFE_INTEGER (2^53 - 1), so a * b < 2^106 < 2^128 (zero wrap!)
  const prod = internSpanTerm(ctx, "(_ BitVec 128)", "(bvmul " + a + " " + b + ")", "wspan");
  if (prod === null) return null;
  const c1 = "(bvule " + prod + " " + bv128Int(Number.MAX_SAFE_INTEGER) + ")";
  if (!chargeWasmChars(ctx.termBudget, c1.length)) return null;
  checks.push(c1);
  nodeMemo.set(expr, prod);
  return prod;
}

function resolveMemoizedPtrSpan(
  ptrParam: SpecParam,
  ctx: WasmLowerCtx,
): { term: string; okSym: string | null } | null {
  const hit = ctx.ptrSpanCache.get(ptrParam.name);
  if (hit !== undefined) return hit;
  if (ptrParam.kind !== "ptr" || ptrParam.spanExpr === null) return null;
  const spanChecks: string[] = [];
  const sp128 = lowerSpanExpr128(ptrParam.spanExpr, ctx, spanChecks, new Map<SpecSpanExpr, string>());
  if (sp128 === null) return null;
  let okSym: string | null = null;
  if (spanChecks.length > 0) {
    let totalLen = 6;
    for (let i = 0; i < spanChecks.length; i++) totalLen += (spanChecks[i] as string).length + 1;
    if (!chargeWasmChars(ctx.termBudget, totalLen)) return null;
    const conj = spanChecks.length === 1 ? (spanChecks[0] as string) : "(and " + spanChecks.join(" ") + ")";
    okSym = internSpanTerm(ctx, "Bool", conj, "wspok");
    if (okSym === null) return null;
  }
  const entry = { term: sp128, okSym };
  ctx.ptrSpanCache.set(ptrParam.name, entry);
  return entry;
}

function appendPtrSpanChecks(
  ptrParam: SpecParam | null,
  endOff128: string,
  ctx: WasmLowerCtx,
  checks: string[],
): boolean {
  if (ctx.termBudget.remaining < 0) return false;
  if (ptrParam === null || ptrParam.kind !== "ptr") return true;
  if (ptrParam.spanExpr !== null) {
    const memo = resolveMemoizedPtrSpan(ptrParam, ctx);
    if (memo === null) return false;
    if (memo.okSym !== null) {
      if (!chargeWasmChars(ctx.termBudget, memo.okSym.length)) return false;
      checks.push(memo.okSym);
    }
    const cmp = "(bvule " + endOff128 + " " + memo.term + ")";
    if (!chargeWasmChars(ctx.termBudget, cmp.length)) return false;
    checks.push(cmp);
    return true;
  }
  if (ptrParam.spanParam !== null) {
    const spBind = ctx.paramBindings.get(ptrParam.spanParam);
    if (spBind === undefined) return false;
    const sp64 = readLocalAs(ctx.entryLocals, spBind, "u64");
    if (sp64 === null) return false;
    const cmp = "(bvule " + endOff128 + " ((_ zero_extend 64) " + sp64 + "))";
    if (!chargeWasmChars(ctx.termBudget, cmp.length)) return false;
    checks.push(cmp);
    return true;
  }
  if (ptrParam.fixedSpan !== null) {
    if (!Number.isSafeInteger(ptrParam.fixedSpan) || ptrParam.fixedSpan < 0) return false;
    const cmp = "(bvule " + endOff128 + " " + bv128Int(ptrParam.fixedSpan) + ")";
    if (!chargeWasmChars(ctx.termBudget, cmp.length)) return false;
    checks.push(cmp);
    return true;
  }
  return true;
}

function readLocalAs(
  locals: readonly StackVal[],
  locName: string,
  targetSort: SpecSort,
  isMemory64: boolean = false,
): string | null {
  if (locName.startsWith("0x")) {
    if (isMemory64) {
      const h = parseWasmU64Hex(locName);
      if (h === null) return null;
      if (targetSort === "u64") return bv64Hex(h.lo, h.hi);
      if (targetSort === "u32") return h.hi === 0 ? bv32(h.lo) : null;
      if (targetSort === "u16") return h.hi === 0 && h.lo <= 0xffff ? bv16(h.lo) : null;
      if (targetSort === "u8") return h.hi === 0 && h.lo <= 0xff ? bv8(h.lo) : null;
      return null;
    }
    const n = parseWasmU32Hex(locName);
    if (n === null) return null;
    if (targetSort === "u32") return bv32(n);
    if (targetSort === "u64") return bv64Int(n);
    if (targetSort === "u16") return n <= 0xffff ? bv16(n) : null;
    if (targetSort === "u8") return n <= 0xff ? bv8(n) : null;
    return null;
  }
  const idx = parseCanonicalWasmLocalIndex(locName);
  if (idx === null) return null;
  const v = locals[idx];
  if (v === undefined) return null;
  // Security Review Finding 2 (at 41ae2c52): never silently narrow a wider i64/v128 local to u32/u16 or read v128 as scalar!
  if (targetSort === "v128" || targetSort === "vec4f" || targetSort === "vec2d") {
    return v.type === "v128" ? v128BvExpr(v) : null;
  }
  if (v.type === "v128") return null;
  if (targetSort === "f32") return v.type === "f32" ? v.expr : null;
  if (targetSort === "f64") return v.type === "f64" ? v.expr : null;
  if (v.type === "f32" || v.type === "f64") return null;
  if ((targetSort === "u32" || targetSort === "u16") && v.type !== "i32") return null;
  const fromW = v.type === "i32" ? 32 : 64;
  if (targetSort === "bool") return "(not (= " + v.expr + " " + (v.type === "i32" ? bv32(0) : bv64Int(0)) + "))";
  return coerceBv(v.expr, fromW, sortWidth(targetSort));
}

function readV128Local(locals: readonly StackVal[], locName: string): string | null {
  const idx = parseCanonicalWasmLocalIndex(locName);
  if (idx === null) return null;
  const v = locals[idx];
  if (v === undefined || v.type !== "v128") return null;
  if (v.expr.length > 0) return v.expr;
  if (v.lanes32 !== undefined && v.lanes32.length === 4) {
    return "(concat " + (v.lanes32[3] as string) + " (concat " + (v.lanes32[2] as string) + " (concat " + (v.lanes32[1] as string) + " " + (v.lanes32[0] as string) + ")))";
  }
  return packLanes(lanesOf(v));
}

function readWasmRetSlotAs(st: WasmSymState, locName: string, targetSort: SpecSort): string | null {
  const retIdx = parseCanonicalWasmRetIndex(locName);
  if (retIdx === null || st.loc.kind !== "returned") return null;
  const rv =
    st.returnedValues !== undefined && st.returnedValues !== null
      ? (st.returnedValues[retIdx] ?? null)
      : retIdx === 0
        ? st.returned
        : null;
  if (rv === null) return null;
  if (!wasmTypeMatchesSpecSort(rv.type, targetSort)) return null;
  if (targetSort === "v128" || targetSort === "vec4f" || targetSort === "vec2d") return v128BvExpr(rv);
  if (targetSort === "f32" || targetSort === "f64") return rv.expr;
  const fromW = rv.type === "i32" ? 32 : 64;
  if (targetSort === "bool") return "(not (= " + rv.expr + " " + (rv.type === "i32" ? bv32(0) : bv64Int(0)) + "))";
  return coerceBv(rv.expr, fromW, sortWidth(targetSort));
}

function exprSort(expr: SpecExpr, spec: RoutineSpec, ctx?: WasmLowerCtx): SpecSort {
  switch (expr.op) {
    case "entry_reg":
      return expr.sort;
    case "param": {
      const p = findParam(spec, expr.name);
      return p !== null && (p.kind === "int" || p.kind === "float") ? p.sort : "u64";
    }
    case "result": {
      const r = findResult(spec, expr.name);
      return r !== null ? r.sort : "u64";
    }
    case "var": return "u64";
    case "let": {
      for (let i = 0; i < spec.lets.length; i++) {
        const l = spec.lets[i] as (typeof spec.lets)[number];
        if (l.name === expr.name) return l.sort;
      }
      return "u64";
    }
    case "acc": return ctx?.accSort ?? "u64";
    case "elem": return ctx?.elemSort ?? "u8";
    case "elem2": return ctx?.elemSort ?? "u8";
    case "idx": return "u64";
    case "lit": return expr.sort;
    case "bin": return exprSort(expr.a, spec, ctx);
    case "bitnot": return exprSort(expr.x, spec, ctx);
    case "zext":
    case "sext": return expr.target;
    case "trunc": return expr.target;
    case "cmp":
    case "and":
    case "or":
    case "not":
    case "quant":
    case "mem_unchanged_all":
    case "frame_outside":
    case "frame_outside_many":
    case "flag":
      return "bool";
    case "vec_broadcast_eq":
    case "vec_eq":
      return "bool";
    case "vec_lane":
      return expr.sort;
    case "vec_lane_sum":
      return "u64";
    case "fp_bin":
    case "fp_fma":
    case "fp_un":
      return expr.sort;
    case "fp_cmp":
    case "fp_pred":
      return "bool";
    case "fp_cast":
      return expr.toSort;
    case "vec4f_lane":
      return "f32";
    case "vec2d_lane":
      return "f64";
    case "ite": return exprSort(expr.thenExpr, spec, ctx);
    case "load": return loadExprSort(expr);
    case "fold_at": {
      for (let i = 0; i < spec.folds.length; i++) {
        const f = spec.folds[i] as SpecFold;
        if (f.name === expr.name) return f.sort;
      }
      return "u64";
    }
    case "reg": return expr.sort;
  }
}

function findSingleQuantLoadPtr(expr: SpecExpr, varName: string): string | null {
  // Returns the unique pointer name if `varName` is used solely as `load(ptr, var(varName))`.
  let found: string | null = null;
  let ok = true;
  function walk(e: SpecExpr): void {
    if (!ok) return;
    switch (e.op) {
      case "var":
        if (e.name === varName) ok = false; // used outside load offset
        return;
      case "load":
        if (e.off.op === "var" && e.off.name === varName) {
          if (found === null) found = e.ptr;
          else if (found !== e.ptr) ok = false;
          return;
        }
        walk(e.off);
        return;
      case "bin": walk(e.a); walk(e.b); return;
      case "bitnot": case "zext": case "sext": case "trunc": case "not": walk(e.x); return;
      case "cmp": walk(e.a); walk(e.b); return;
      case "and": case "or": for (let i = 0; i < e.args.length; i++) walk(e.args[i] as SpecExpr); return;
      case "ite": walk(e.cond); walk(e.thenExpr); walk(e.elseExpr); return;
      case "quant": walk(e.lo); walk(e.hi); if (e.varName !== varName) walk(e.body); return;
      case "fold_at": walk(e.index); return;
      case "frame_outside": walk(e.off); walk(e.len); return;
      case "frame_outside_many": for (let i = 0; i < e.regions.length; i++) { walk(e.regions[i]!.off); walk(e.regions[i]!.len); } return;
      default: return;
    }
  }
  walk(expr);
  return ok ? found : null;
}

function zeroBvSort(s: SpecSort): string {
  if (s === "u8") return bv8(0);
  if (s === "u16") return bv16(0);
  if (s === "u32") return bv32(0);
  if (s === "u64") return bv64Int(0);
  if (s === "u128" || s === "v128") return "#x00000000000000000000000000000000";
  return "(concat #b0 " + bv64Int(0) + ")";
}

function shiftMaskForSort(s: SpecSort): string | null {
  if (s === "u8") return bv8(7);
  if (s === "u16") return bv16(15);
  if (s === "u32") return bv32(31);
  if (s === "u64") return bv64Int(63);
  if (s === "u128") return "#x0000000000000000000000000000007f";
  return null;
}

function lowerWasmExpr(expr: SpecExpr, ctx: WasmLowerCtx): string | null {
  if (ctx.termBudget.remaining < 0) return null;
  const out = lowerWasmExprInner(expr, ctx);
  if (out === null) return null;
  if (!chargeWasmChars(ctx.termBudget, out.length)) return null;
  return out;
}

function lowerWasmExprInner(expr: SpecExpr, ctx: WasmLowerCtx): string | null {
  switch (expr.op) {
    case "entry_reg":
      return readLocalAs(ctx.entryLocals, expr.name, expr.sort, ctx.isMemory64);
    case "param": {
      const p = findParam(ctx.spec, expr.name);
      const binding = ctx.paramBindings.get(expr.name);
      if (p === null || binding === undefined) return null;
      return readLocalAs(ctx.entryLocals, binding, p.kind === "int" || p.kind === "float" ? p.sort : "u64", ctx.isMemory64);
    }
    case "result": {
      const r = findResult(ctx.spec, expr.name);
      if (r === null) return null;
      const retExpr = ctx.retExprs.get(expr.name);
      if (retExpr !== undefined) {
        return lowerWasmExpr(retExpr, ctx);
      }
      const retLoc = ctx.retBindings.get(expr.name);
      if (retLoc === undefined) return null;
      const retIdx = parseCanonicalWasmRetIndex(retLoc);
      if (retIdx !== null) {
        const rv =
          ctx.curState.returnedValues !== undefined && ctx.curState.returnedValues !== null
            ? (ctx.curState.returnedValues[retIdx] ?? null)
            : retIdx === 0
              ? ctx.curState.returned
              : null;
        if (rv === null) return null;
        if (!wasmTypeMatchesSpecSort(rv.type, r.sort)) return null;
        if (r.sort === "v128" || r.sort === "vec4f" || r.sort === "vec2d") return v128BvExpr(rv);
        if (r.sort === "f32" || r.sort === "f64") return rv.expr;
        const fromW = rv.type === "i32" ? 32 : 64;
        if (r.sort === "bool") return "(not (= " + rv.expr + " " + bv32(0) + "))";
        return coerceBv(rv.expr, fromW, sortWidth(r.sort));
      }
      return readLocalAs(ctx.curState.locals, retLoc, r.sort, ctx.isMemory64);
    }
    case "var": return ctx.vars.get(expr.name) ?? null;
    case "let": return ctx.letTerms.get(expr.name) ?? null;
    case "acc": return ctx.accTerm;
    case "elem": return ctx.elemTerm;
    case "elem2": return ctx.elem2Term ?? null;
    case "idx": return ctx.idxTerm ?? null;
    case "lit": return expr.sort === "bool" ? (expr.boolValue ? "true" : "false") : u65ToSmt(expr.value, expr.sort, expr.hex128);
    case "bin": {
      const a = lowerWasmExpr(expr.a, ctx);
      const b = lowerWasmExpr(expr.b, ctx);
      if (a === null || b === null) return null;
      const sort = exprSort(expr.a, ctx.spec, ctx);
      // Security Review Finding 1: udiv/urem require proving divisor != 0 to match portable evaluator.
      if (expr.binOp === "udiv" || expr.binOp === "urem") {
        const wrappedDiv = wrapObligationWithContext("(not (= " + b + " " + zeroBvSort(sort) + "))", ctx);
        if (wrappedDiv === null) return null;
        ctx.divNonZeroObligations.push(wrappedDiv);
      }
      if (expr.binOp === "sdiv" || expr.binOp === "srem") {
        const guardPred =
          "(and (not (= " + b + " " + zeroBvSort(sort) + ")) (not (and (= " + a + " " + bvIntMinSort(sort) + ") (= " + b + " " + bvAllOnesSort(sort) + "))))";
        const wrappedDiv = wrapObligationWithContext(guardPred, ctx);
        if (wrappedDiv === null) return null;
        ctx.divNonZeroObligations.push(wrappedDiv);
      }
      // Security Review Finding 3: shl/lshr/ashr mask shift count by (width - 1) to match portable evaluator.
      let rhs = b;
      if (expr.binOp === "shl" || expr.binOp === "lshr" || expr.binOp === "ashr") {
        const mask = shiftMaskForSort(sort);
        if (mask !== null) rhs = "(bvand " + b + " " + mask + ")";
      }
      const opMap: Record<string, string> = {
        add: "bvadd", sub: "bvsub", mul: "bvmul", udiv: "bvudiv", urem: "bvurem",
        sdiv: "bvsdiv", srem: "bvsrem",
        bitand: "bvand", bitor: "bvor", bitxor: "bvxor", shl: "bvshl", lshr: "bvlshr", ashr: "bvashr",
      };
      return "(" + (opMap[expr.binOp] as string) + " " + a + " " + rhs + ")";
    }
    case "bitnot": {
      const x = lowerWasmExpr(expr.x, ctx);
      return x === null ? null : "(bvnot " + x + ")";
    }
    case "zext": {
      const x = lowerWasmExpr(expr.x, ctx);
      if (x === null) return null;
      const fromW = sortWidth(exprSort(expr.x, ctx.spec, ctx));
      const toW = sortWidth(expr.target);
      return coerceBv(x, fromW, toW);
    }
    case "sext": {
      const x = lowerWasmExpr(expr.x, ctx);
      if (x === null) return null;
      const fromW = sortWidth(exprSort(expr.x, ctx.spec, ctx));
      const toW = sortWidth(expr.target);
      return fromW === toW ? x : "((_ sign_extend " + String(toW - fromW) + ") " + x + ")";
    }
    case "trunc": {
      const x = lowerWasmExpr(expr.x, ctx);
      if (x === null) return null;
      const toW = sortWidth(expr.target);
      return "((_ extract " + String(toW - 1) + " 0) " + x + ")";
    }
    case "cmp": {
      const a = lowerWasmExpr(expr.a, ctx);
      const b = lowerWasmExpr(expr.b, ctx);
      if (a === null || b === null) return null;
      if (expr.cmpOp === "eq") return "(= " + a + " " + b + ")";
      if (expr.cmpOp === "ne") return "(not (= " + a + " " + b + "))";
      const cmpMap: Record<string, string> = {
        ult: "bvult", ule: "bvule", ugt: "bvugt", uge: "bvuge",
        slt: "bvslt", sle: "bvsle", sgt: "bvsgt", sge: "bvsge",
      };
      return "(" + (cmpMap[expr.cmpOp] as string) + " " + a + " " + b + ")";
    }
    case "and": {
      if (expr.args.length === 0) return "true";
      const parts: string[] = [];
      const savedGuardsLen = ctx.guardConds.length;
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerWasmExpr(expr.args[i] as SpecExpr, ctx);
        if (p === null) {
          ctx.guardConds.length = savedGuardsLen;
          return null;
        }
        parts.push(p);
        ctx.guardConds.push(p);
      }
      ctx.guardConds.length = savedGuardsLen;
      return parts.length === 1 ? (parts[0] as string) : "(and " + parts.join(" ") + ")";
    }
    case "or": {
      if (expr.args.length === 0) return "false";
      const parts: string[] = [];
      const savedGuardsLen = ctx.guardConds.length;
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerWasmExpr(expr.args[i] as SpecExpr, ctx);
        if (p === null) {
          ctx.guardConds.length = savedGuardsLen;
          return null;
        }
        parts.push(p);
        ctx.guardConds.push("(not " + p + ")");
      }
      ctx.guardConds.length = savedGuardsLen;
      return parts.length === 1 ? (parts[0] as string) : "(or " + parts.join(" ") + ")";
    }
    case "not": {
      const x = lowerWasmExpr(expr.x, ctx);
      return x === null ? null : "(not " + x + ")";
    }
    case "ite": {
      const c = lowerWasmExpr(expr.cond, ctx);
      if (c === null) return null;
      ctx.guardConds.push(c);
      const t = lowerWasmExpr(expr.thenExpr, ctx);
      ctx.guardConds.pop();
      if (t === null) return null;
      ctx.guardConds.push("(not " + c + ")");
      const e = lowerWasmExpr(expr.elseExpr, ctx);
      ctx.guardConds.pop();
      return e === null ? null : "(ite " + c + " " + t + " " + e + ")";
    }
    case "load": {
      const binding = ctx.paramBindings.get(expr.ptr);
      if (binding === undefined) return null;
      const mem = expr.mem === "pre" ? ctx.entryMem : ctx.curState.mem;
      const postHavoc = expr.mem === "post" ? ctx.conditionalPostHavoc : null;
      const ptrParam = findParam(ctx.spec, expr.ptr);

      if (ctx.isMemory64) {
        const base64 = readLocalAs(ctx.entryLocals, binding, "u64", true);
        if (base64 === null) return null;

        const emitLoadDefinedObligation66 = (off66: string): boolean => {
          if (ctx.termBudget.remaining < 0) return false;
          // Exact 66-bit unsigned check: base64 + off64 + width <= memBytes (max 2^65 + 6 < 2^66, zero wrap).
          const base66 = "((_ zero_extend 2) " + base64 + ")";
          const endOff66 = "(bvadd " + off66 + " " + bv66Int(expr.width) + ")";
          const endAddr66 = "(bvadd " + base66 + " " + endOff66 + ")";
          const memCheck = "(bvule " + endAddr66 + " " + memBytesBv66(ctx.memBytes) + ")";
          if (!chargeWasmChars(ctx.termBudget, memCheck.length)) return false;
          const checks: string[] = [memCheck];
          const endOff128 = "((_ zero_extend 62) " + endOff66 + ")";
          if (!appendPtrSpanChecks(ptrParam, endOff128, ctx, checks)) return false;
          let predLen = 6;
          for (let i = 0; i < checks.length; i++) predLen += (checks[i] as string).length + 1;
          if (!chargeWasmChars(ctx.termBudget, predLen)) return false;
          const checkPred = checks.length === 1 ? (checks[0] as string) : "(and " + checks.join(" ") + ")";
          const wrapped = wrapObligationWithContext(checkPred, ctx);
          if (wrapped === null) return null !== null;
          ctx.divNonZeroObligations.push(wrapped);
          return true;
        };

        const loadSort64 = "(_ BitVec " + String(expr.width * 8) + ")";
        if (expr.off.op === "var") {
          const directAddr = ctx.quantAddrs.get(quantAddrKey(expr.ptr, expr.off.name));
          if (directAddr !== undefined) {
            const off66 = "((_ zero_extend 2) (bvsub " + directAddr + " " + base64 + "))";
            if (!emitLoadDefinedObligation66(off66)) return null;
            return loadMemPostAware(mem, directAddr, expr.width, true, postHavoc);
          }
        }
        const off64 = lowerWasmExpr(expr.off, ctx);
        if (off64 === null) return null;
        if (!emitLoadDefinedObligation66("((_ zero_extend 2) " + off64 + ")")) return null;
        const rawLoad64 = loadMemPostAware(mem, "(bvadd " + base64 + " " + off64 + ")", expr.width, true, postHavoc);
        if (expr.width > 1 && ctx.activeQuants.length === 0) {
          if (ctx.seenLoads === undefined) ctx.seenLoads = new Set<string>();
          if ((ctx.seenLoads.has(rawLoad64) && ctx.termBudget.remaining < MAX_TERM_CHARS / 2) || rawLoad64.length > 4096) {
            return internSpanTerm(ctx, loadSort64, rawLoad64, "wload");
          }
          ctx.seenLoads.add(rawLoad64);
        }
        if (!chargeWasmChars(ctx.termBudget, rawLoad64.length)) return null;
        return rawLoad64;
      }

      const base32 = readLocalAs(ctx.entryLocals, binding, "u32");
      if (base32 === null) return null;

      const emitLoadDefinedObligation = (off65: string): boolean => {
        if (ctx.termBudget.remaining < 0) return false;
        const base65 = "((_ zero_extend 33) " + base32 + ")";
        const endOff65 = "(bvadd " + off65 + " " + bv65Int(expr.width) + ")";
        const endAddr65 = "(bvadd " + base65 + " " + endOff65 + ")";
        const memCheck = "(bvule " + endAddr65 + " " + memBytesBv65(ctx.memBytes) + ")";
        if (!chargeWasmChars(ctx.termBudget, memCheck.length)) return false;
        const checks: string[] = [memCheck];
        const endOff128 = "((_ zero_extend 63) " + endOff65 + ")";
        if (!appendPtrSpanChecks(ptrParam, endOff128, ctx, checks)) return false;
        let predLen = 6;
        for (let i = 0; i < checks.length; i++) predLen += (checks[i] as string).length + 1;
        if (!chargeWasmChars(ctx.termBudget, predLen)) return false;
        const checkPred = checks.length === 1 ? (checks[0] as string) : "(and " + checks.join(" ") + ")";
        const wrapped = wrapObligationWithContext(checkPred, ctx);
        if (wrapped === null) return false;
        ctx.divNonZeroObligations.push(wrapped);
        return true;
      };

      const loadSort32 = "(_ BitVec " + String(expr.width * 8) + ")";
      // Fast bijective address variable: if `off` is a shifted address var `addrVar` for this `ptr`,
      // `base32 + (addrVar - base32) == addrVar` directly (enables pure `(select mem a)` E-matching!).
      // Security Review Finding 4: use injective length-prefixed key in dedicated `quantAddrs` map.
      if (expr.off.op === "var") {
        const directAddr = ctx.quantAddrs.get(quantAddrKey(expr.ptr, expr.off.name));
        if (directAddr !== undefined) {
          const off65 = "((_ zero_extend 33) (bvsub " + directAddr + " " + base32 + "))";
          if (!emitLoadDefinedObligation(off65)) return null;
          return loadMemPostAware(mem, directAddr, expr.width, false, postHavoc);
        }
      }
      const off64 = lowerWasmExpr(expr.off, ctx);
      if (off64 === null) return null;
      // Security Review Finding 5: check exact 65-bit span & linear-memory address definedness BEFORE narrowing u64->32.
      if (!emitLoadDefinedObligation("((_ zero_extend 1) " + off64 + ")")) return null;
      const off32 =
        off64.startsWith("((_ zero_extend 32) ") && off64.endsWith(")")
          ? off64.slice("((_ zero_extend 32) ".length, off64.length - 1)
          : "((_ extract 31 0) " + off64 + ")";
      const rawLoad32 = loadMemPostAware(mem, "(bvadd " + base32 + " " + off32 + ")", expr.width, false, postHavoc);
      if (expr.width > 1 && ctx.activeQuants.length === 0) {
        if (ctx.seenLoads === undefined) ctx.seenLoads = new Set<string>();
        if ((ctx.seenLoads.has(rawLoad32) && ctx.termBudget.remaining < MAX_TERM_CHARS / 2) || rawLoad32.length > 4096) {
          return internSpanTerm(ctx, loadSort32, rawLoad32, "wload");
        }
        ctx.seenLoads.add(rawLoad32);
      }
      if (!chargeWasmChars(ctx.termBudget, rawLoad32.length)) return null;
      return rawLoad32;
    }
    case "quant": {
      const lo = lowerWasmExpr(expr.lo, ctx);
      const hi = lowerWasmExpr(expr.hi, ctx);
      if (lo === null || hi === null) return null;
      const isZeroLo = lo === "#x0000000000000000";
      const qid = ctx.nextQuantId.n;
      ctx.nextQuantId.n += 1;
      const qv = "qv_" + String(qid);
      const prev = ctx.vars.get(expr.varName);

      if (ctx.isMemory64) {
        if (isZeroLo) {
          const singlePtr = findSingleQuantLoadPtr(expr.body, expr.varName);
          if (singlePtr !== null) {
            const pBind = ctx.paramBindings.get(singlePtr);
            const pBase = pBind !== undefined ? readLocalAs(ctx.entryLocals, pBind, "u64", true) : null;
            if (pBase !== null) {
              const addrVar = "qa_" + String(qid);
              const addrKey = quantAddrKey(singlePtr, expr.varName);
              const prevAddr = ctx.quantAddrs.get(addrKey);
              const inRange = "(bvult (bvsub " + addrVar + " " + pBase + ") " + hi + ")";
              ctx.quantAddrs.set(addrKey, addrVar);
              ctx.activeQuants.push({ smtVar: addrVar, smtSort: "(_ BitVec 64)", inRange });
              const body = lowerWasmExpr(expr.body, ctx);
              ctx.activeQuants.pop();
              if (prevAddr === undefined) ctx.quantAddrs.delete(addrKey);
              else ctx.quantAddrs.set(addrKey, prevAddr);
              if (body === null) return null;
              if (expr.quant === "forall") {
                return "(forall ((" + addrVar + " (_ BitVec 64))) (=> " + inRange + " " + body + "))";
              }
              return "(exists ((" + addrVar + " (_ BitVec 64))) (and " + inRange + " " + body + "))";
            }
          }
        }
        const inRange = "(and (bvule " + lo + " " + qv + ") (bvult " + qv + " " + hi + "))";
        ctx.vars.set(expr.varName, qv);
        ctx.activeQuants.push({ smtVar: qv, smtSort: "(_ BitVec 64)", inRange });
        const body = lowerWasmExpr(expr.body, ctx);
        ctx.activeQuants.pop();
        if (prev === undefined) ctx.vars.delete(expr.varName);
        else ctx.vars.set(expr.varName, prev);
        if (body === null) return null;
        if (expr.quant === "forall") {
          return "(forall ((" + qv + " (_ BitVec 64))) (=> " + inRange + " " + body + "))";
        }
        return "(exists ((" + qv + " (_ BitVec 64))) (and " + inRange + " " + body + "))";
      }

      let hi32: string | null = null;
      if (isZeroLo && hi.startsWith("((_ zero_extend 32) ") && hi.endsWith(")")) {
        hi32 = hi.slice("((_ zero_extend 32) ".length, hi.length - 1);
      } else if (isZeroLo && hi.startsWith("#x00000000") && hi.length === 18) {
        hi32 = "#x" + hi.slice(10);
      }
      if (hi32 !== null) {
        // Exact bijective address-variable change `a = base + j` when `var` only indexes `load(ptr, var)`!
        const singlePtr = findSingleQuantLoadPtr(expr.body, expr.varName);
        if (singlePtr !== null) {
          const pBind = ctx.paramBindings.get(singlePtr);
          const pBase = pBind !== undefined ? readLocalAs(ctx.entryLocals, pBind, "u32") : null;
          if (pBase !== null) {
            const addrVar = "qa_" + String(qid);
            const addrKey = quantAddrKey(singlePtr, expr.varName);
            const prevAddr = ctx.quantAddrs.get(addrKey);
            const inRange = "(bvult (bvsub " + addrVar + " " + pBase + ") " + hi32 + ")";
            ctx.quantAddrs.set(addrKey, addrVar);
            ctx.activeQuants.push({ smtVar: addrVar, smtSort: "(_ BitVec 32)", inRange });
            const body = lowerWasmExpr(expr.body, ctx);
            ctx.activeQuants.pop();
            if (prevAddr === undefined) ctx.quantAddrs.delete(addrKey);
            else ctx.quantAddrs.set(addrKey, prevAddr);
            if (body === null) return null;
            if (expr.quant === "forall") {
              return "(forall ((" + addrVar + " (_ BitVec 32))) (=> " + inRange + " " + body + "))";
            }
            return "(exists ((" + addrVar + " (_ BitVec 32))) (and " + inRange + " " + body + "))";
          }
        }
        const inRange = "(bvult " + qv + " " + hi32 + ")";
        ctx.vars.set(expr.varName, "((_ zero_extend 32) " + qv + ")");
        ctx.activeQuants.push({ smtVar: qv, smtSort: "(_ BitVec 32)", inRange });
        const body = lowerWasmExpr(expr.body, ctx);
        ctx.activeQuants.pop();
        if (prev === undefined) ctx.vars.delete(expr.varName);
        else ctx.vars.set(expr.varName, prev);
        if (body === null) return null;
        if (expr.quant === "forall") {
          return "(forall ((" + qv + " (_ BitVec 32))) (=> " + inRange + " " + body + "))";
        }
        return "(exists ((" + qv + " (_ BitVec 32))) (and " + inRange + " " + body + "))";
      }
      const inRange = "(and (bvule " + lo + " " + qv + ") (bvult " + qv + " " + hi + "))";
      ctx.vars.set(expr.varName, qv);
      ctx.activeQuants.push({ smtVar: qv, smtSort: "(_ BitVec 64)", inRange });
      const body = lowerWasmExpr(expr.body, ctx);
      ctx.activeQuants.pop();
      if (prev === undefined) ctx.vars.delete(expr.varName);
      else ctx.vars.set(expr.varName, prev);
      if (body === null) return null;
      if (expr.quant === "forall") {
        return "(forall ((" + qv + " (_ BitVec 64))) (=> " + inRange + " " + body + "))";
      }
      return "(exists ((" + qv + " (_ BitVec 64))) (and " + inRange + " " + body + "))";
    }
    case "fold_at": {
      const fnName = ctx.foldFnNames.get(expr.name);
      const idx = lowerWasmExpr(expr.index, ctx);
      if (fnName === undefined || idx === null) return null;
      return "(" + fnName + " " + idx + ")";
    }
    case "mem_unchanged_all": {
      if (ctx.conditionalPostHavoc !== null) {
        const fa = "ma_" + ctx.quantPrefix + String(ctx.nextQuantId.n);
        ctx.nextQuantId.n += 1;
        const faSort = ctx.isMemory64 ? "(_ BitVec 64)" : "(_ BitVec 32)";
        const postByte = selectPostByte(ctx.curState.mem, fa, ctx.isMemory64, ctx.conditionalPostHavoc);
        return "(forall ((" + fa + " " + faSort + ")) (= " + postByte + " (select " + ctx.entryMem + " " + fa + ")))";
      }
      return "(= " + ctx.curState.mem + " " + ctx.entryMem + ")";
    }
    case "frame_outside": {
      const binding = ctx.paramBindings.get(expr.ptr);
      if (binding === undefined) return null;
      const baseTerm = ctx.isMemory64
        ? readLocalAs(ctx.entryLocals, binding, "u64", true)
        : readLocalAs(ctx.entryLocals, binding, "u32", false);
      const off64 = lowerWasmExpr(expr.off, ctx);
      const len64 = lowerWasmExpr(expr.len, ctx);
      if (baseTerm === null || off64 === null || len64 === null) return null;
      // Exact 66-bit unsigned interval: max `base + off + len` is 3*(2^64-1) < 2^66 (zero wrap).
      const base66 = ctx.isMemory64
        ? "((_ zero_extend 2) " + baseTerm + ")"
        : "((_ zero_extend 34) " + baseTerm + ")";
      const off66 = "((_ zero_extend 2) " + off64 + ")";
      const len66 = "((_ zero_extend 2) " + len64 + ")";
      const wLo66 = "(bvadd " + base66 + " " + off66 + ")";
      const wHi66 = "(bvadd " + wLo66 + " " + len66 + ")";
      const memCheck = "(bvule " + wHi66 + " " + memBytesBv66(ctx.memBytes) + ")";
      if (!chargeWasmChars(ctx.termBudget, memCheck.length)) return null;
      const rangeChecks: string[] = [memCheck];
      const ptrParam = findParam(ctx.spec, expr.ptr);
      const endOff128 = "(bvadd ((_ zero_extend 64) " + off64 + ") ((_ zero_extend 64) " + len64 + "))";
      if (!appendPtrSpanChecks(ptrParam, endOff128, ctx, rangeChecks)) return null;
      let predLen = 6;
      for (let i = 0; i < rangeChecks.length; i++) predLen += (rangeChecks[i] as string).length + 1;
      if (!chargeWasmChars(ctx.termBudget, predLen)) return null;
      const rangePred = rangeChecks.length === 1 ? (rangeChecks[0] as string) : "(and " + rangeChecks.join(" ") + ")";
      const wrapped = wrapObligationWithContext(rangePred, ctx);
      if (wrapped === null) return null;
      ctx.divNonZeroObligations.push(wrapped);
      const fa = "fa_" + ctx.quantPrefix + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const faSort = ctx.isMemory64 ? "(_ BitVec 64)" : "(_ BitVec 32)";
      const fa66 = ctx.isMemory64 ? "((_ zero_extend 2) " + fa + ")" : "((_ zero_extend 34) " + fa + ")";
      const postByte = selectPostByte(ctx.curState.mem, fa, ctx.isMemory64, ctx.conditionalPostHavoc);
      return "(forall ((" + fa + " " + faSort + ")) (=> (or (bvult " + fa66 + " " + wLo66 + ") (bvuge " + fa66 + " " + wHi66 + ")) (= " + postByte + " (select " + ctx.entryMem + " " + fa + "))))";
    }
    case "frame_outside_many": {
      const fa = "fa_" + ctx.quantPrefix + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const faSort = ctx.isMemory64 ? "(_ BitVec 64)" : "(_ BitVec 32)";
      const fa66 = ctx.isMemory64 ? "((_ zero_extend 2) " + fa + ")" : "((_ zero_extend 34) " + fa + ")";
      const outsideParts: string[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        const binding = ctx.paramBindings.get(reg.ptr);
        if (binding === undefined) return null;
        const baseTerm = ctx.isMemory64
          ? readLocalAs(ctx.entryLocals, binding, "u64", true)
          : readLocalAs(ctx.entryLocals, binding, "u32", false);
        const off64 = lowerWasmExpr(reg.off, ctx);
        const len64 = lowerWasmExpr(reg.len, ctx);
        if (baseTerm === null || off64 === null || len64 === null) return null;
        const base66 = ctx.isMemory64
          ? "((_ zero_extend 2) " + baseTerm + ")"
          : "((_ zero_extend 34) " + baseTerm + ")";
        const off66 = "((_ zero_extend 2) " + off64 + ")";
        const len66 = "((_ zero_extend 2) " + len64 + ")";
        const wLo66 = "(bvadd " + base66 + " " + off66 + ")";
        const wHi66 = "(bvadd " + wLo66 + " " + len66 + ")";
        const memCheck = "(bvule " + wHi66 + " " + memBytesBv66(ctx.memBytes) + ")";
        if (!chargeWasmChars(ctx.termBudget, memCheck.length)) return null;
        const rangeChecks: string[] = [memCheck];
        const ptrParam = findParam(ctx.spec, reg.ptr);
        const endOff128 = "(bvadd ((_ zero_extend 64) " + off64 + ") ((_ zero_extend 64) " + len64 + "))";
        if (!appendPtrSpanChecks(ptrParam, endOff128, ctx, rangeChecks)) return null;
        let predLen = 6;
        for (let k = 0; k < rangeChecks.length; k++) predLen += (rangeChecks[k] as string).length + 1;
        if (!chargeWasmChars(ctx.termBudget, predLen)) return null;
        const rangePred = rangeChecks.length === 1 ? (rangeChecks[0] as string) : "(and " + rangeChecks.join(" ") + ")";
        const wrapped = wrapObligationWithContext(rangePred, ctx);
        if (wrapped === null) return null;
        ctx.divNonZeroObligations.push(wrapped);
        outsideParts.push("(or (bvult " + fa66 + " " + wLo66 + ") (bvuge " + fa66 + " " + wHi66 + "))");
      }
      const guard = outsideParts.length === 1 ? (outsideParts[0] as string) : "(and " + outsideParts.join(" ") + ")";
      const postByte = selectPostByte(ctx.curState.mem, fa, ctx.isMemory64, ctx.conditionalPostHavoc);
      return "(forall ((" + fa + " " + faSort + ")) (=> " + guard + " (= " + postByte + " (select " + ctx.entryMem + " " + fa + "))))";
    }
    case "reg": {
      if (parseCanonicalWasmRetIndex(expr.name) !== null) {
        return readWasmRetSlotAs(ctx.curState, expr.name, expr.sort);
      }
      return readLocalAs(ctx.curState.locals, expr.name, expr.sort, ctx.isMemory64);
    }
    case "flag":
      return null;
    case "vec_broadcast_eq": {
      const vecTerm = readV128Local(ctx.curState.locals, expr.reg);
      if (vecTerm === null) return null;
      const val = lowerWasmExpr(expr.value, ctx);
      if (val === null) return null;
      const valSort = exprSort(expr.value, ctx.spec, ctx);
      const byteTerm = valSort === "u8" ? val : "((_ extract 7 0) " + val + ")";
      const parts: string[] = [];
      for (let i = 0; i < 16; i++) parts.push(byteTerm);
      return "(= " + vecTerm + " " + packLanes(parts) + ")";
    }
    case "vec_eq": {
      if (!/^[0-9a-fA-F]{32}$/.test(expr.hex)) return null;
      const vecTerm = readV128Local(ctx.curState.locals, expr.reg);
      if (vecTerm === null) return null;
      return "(= " + vecTerm + " #x" + expr.hex.toLowerCase() + ")";
    }
    case "vec_lane": {
      const vecTerm = readV128Local(ctx.curState.locals, expr.reg);
      if (vecTerm === null) return null;
      const maxLanes = 128 / expr.laneBits;
      if (!Number.isInteger(expr.index) || expr.index < 0 || expr.index >= maxLanes) return null;
      const loBit = expr.index * expr.laneBits;
      const hiBit = loBit + expr.laneBits - 1;
      const raw = "((_ extract " + String(hiBit) + " " + String(loBit) + ") " + vecTerm + ")";
      if (expr.laneBits === 16) return "((_ zero_extend 16) " + raw + ")";
      return raw;
    }
    case "vec_lane_sum": {
      const vecTerm = readV128Local(ctx.curState.locals, expr.reg);
      if (vecTerm === null) return null;
      const nLanes = 128 / expr.laneBits;
      let sum = bv64Int(0);
      for (let i = 0; i < nLanes; i++) {
        const loBit = i * expr.laneBits;
        const hiBit = loBit + expr.laneBits - 1;
        const lane = "((_ extract " + String(hiBit) + " " + String(loBit) + ") " + vecTerm + ")";
        const ext = expr.laneBits === 64 ? lane : "((_ zero_extend " + String(64 - expr.laneBits) + ") " + lane + ")";
        sum = i === 0 ? ext : "(bvadd " + sum + " " + ext + ")";
      }
      return sum;
    }
    case "vec4f_lane": {
      const x = lowerWasmExpr(expr.x, ctx);
      if (x === null) return null;
      const loBit = expr.lane * 32;
      const hiBit = loBit + 31;
      return "((_ extract " + String(hiBit) + " " + String(loBit) + ") " + x + ")";
    }
    case "vec2d_lane": {
      const x = lowerWasmExpr(expr.x, ctx);
      if (x === null) return null;
      const loBit = expr.lane * 64;
      const hiBit = loBit + 63;
      return "((_ extract " + String(hiBit) + " " + String(loBit) + ") " + x + ")";
    }
    case "fp_bin":
    case "fp_fma":
    case "fp_un":
    case "fp_cmp":
    case "fp_pred":
    case "fp_cast":
      return lowerFpSpecExprToSmt(
        expr,
        (c) => lowerWasmExpr(c, ctx),
        (fpSort, fpTerm) => {
          const sym = "spec_fpbv_" + ctx.quantPrefix + String(ctx.nextQuantId.n);
          ctx.nextQuantId.n += 1;
          const boundVars: FpWitnessBoundVar[] = [];
          for (let qi = 0; qi < ctx.activeQuants.length; qi++) {
            const q = ctx.activeQuants[qi]!;
            boundVars.push({ smtVar: q.smtVar, smtSort: q.smtSort, guard: q.inRange });
          }
          const w = buildFpToBvWitness(fpSort, sym, fpTerm, boundVars);
          if (!chargeWasmChars(ctx.termBudget, w.decl.length + w.constraint.length)) return null;
          ctx.curState.extraDecls.push(w.decl);
          ctx.curState.extraAsserts.push(w.constraint);
          return w.term;
        },
      );
  }
}

function u64LitWasm(n: number): SpecExpr {
  const lo = n >>> 0;
  const hi = Math.floor(n / 4_294_967_296) >>> 0;
  return { op: "lit", sort: "u64", raw: String(n), value: { lo, hi, bit64: 0 }, boolValue: false };
}

function substVarWasm(expr: SpecExpr, name: string, replacement: SpecExpr): SpecExpr {
  switch (expr.op) {
    case "var":
      return expr.name === name ? replacement : expr;
    case "param":
    case "result":
    case "let":
    case "acc":
    case "elem":
    case "elem2":
    case "idx":
    case "lit":
    case "mem_unchanged_all":
    case "reg":
    case "entry_reg":
    case "flag":
    case "vec_eq":
    case "vec_lane":
    case "vec_lane_sum":
      return expr;
    case "bin":
      return { op: "bin", binOp: expr.binOp, a: substVarWasm(expr.a, name, replacement), b: substVarWasm(expr.b, name, replacement) };
    case "bitnot":
      return { op: "bitnot", x: substVarWasm(expr.x, name, replacement) };
    case "zext":
      return { op: "zext", target: expr.target, x: substVarWasm(expr.x, name, replacement) };
    case "sext":
      return { op: "sext", target: expr.target, x: substVarWasm(expr.x, name, replacement) };
    case "trunc":
      return { op: "trunc", target: expr.target, x: substVarWasm(expr.x, name, replacement) };
    case "cmp":
      return { op: "cmp", cmpOp: expr.cmpOp, a: substVarWasm(expr.a, name, replacement), b: substVarWasm(expr.b, name, replacement) };
    case "and":
      return { op: "and", args: expr.args.map((a) => substVarWasm(a, name, replacement)) };
    case "or":
      return { op: "or", args: expr.args.map((a) => substVarWasm(a, name, replacement)) };
    case "not":
      return { op: "not", x: substVarWasm(expr.x, name, replacement) };
    case "ite":
      return {
        op: "ite",
        cond: substVarWasm(expr.cond, name, replacement),
        thenExpr: substVarWasm(expr.thenExpr, name, replacement),
        elseExpr: substVarWasm(expr.elseExpr, name, replacement),
      };
    case "load":
      return expr.sort !== undefined
        ? { op: "load", width: expr.width, sort: expr.sort, mem: expr.mem, ptr: expr.ptr, off: substVarWasm(expr.off, name, replacement) }
        : { op: "load", width: expr.width, mem: expr.mem, ptr: expr.ptr, off: substVarWasm(expr.off, name, replacement) };
    case "frame_outside":
      return {
        op: "frame_outside",
        ptr: expr.ptr,
        off: substVarWasm(expr.off, name, replacement),
        len: substVarWasm(expr.len, name, replacement),
      };
    case "frame_outside_many":
      return {
        op: "frame_outside_many",
        regions: expr.regions.map((r) => ({
          ptr: r.ptr,
          off: substVarWasm(r.off, name, replacement),
          len: substVarWasm(r.len, name, replacement),
        })),
      };
    case "fold_at":
      return { op: "fold_at", name: expr.name, index: substVarWasm(expr.index, name, replacement) };
    case "vec_broadcast_eq":
      return { op: "vec_broadcast_eq", reg: expr.reg, value: substVarWasm(expr.value, name, replacement) };
    case "fp_bin":
      return {
        op: "fp_bin",
        fpOp: expr.fpOp,
        sort: expr.sort,
        rm: expr.rm,
        a: substVarWasm(expr.a, name, replacement),
        b: substVarWasm(expr.b, name, replacement),
      };
    case "fp_fma":
      return {
        op: "fp_fma",
        sort: expr.sort,
        rm: expr.rm,
        a: substVarWasm(expr.a, name, replacement),
        b: substVarWasm(expr.b, name, replacement),
        c: substVarWasm(expr.c, name, replacement),
      };
    case "fp_un":
      return { op: "fp_un", fpOp: expr.fpOp, sort: expr.sort, rm: expr.rm, x: substVarWasm(expr.x, name, replacement) };
    case "fp_cmp":
      return { op: "fp_cmp", cmpOp: expr.cmpOp, sort: expr.sort, a: substVarWasm(expr.a, name, replacement), b: substVarWasm(expr.b, name, replacement) };
    case "fp_pred":
      return { op: "fp_pred", pred: expr.pred, sort: expr.sort, x: substVarWasm(expr.x, name, replacement) };
    case "fp_cast":
      return { op: "fp_cast", kind: expr.kind, fromSort: expr.fromSort, toSort: expr.toSort, rm: expr.rm, x: substVarWasm(expr.x, name, replacement) };
    case "vec4f_lane":
      return { op: "vec4f_lane", lane: expr.lane, x: substVarWasm(expr.x, name, replacement) };
    case "vec2d_lane":
      return { op: "vec2d_lane", lane: expr.lane, x: substVarWasm(expr.x, name, replacement) };
    case "quant": {
      if (expr.varName === name) return expr;
      return {
        op: "quant",
        quant: expr.quant,
        varName: expr.varName,
        lo: substVarWasm(expr.lo, name, replacement),
        hi: substVarWasm(expr.hi, name, replacement),
        body: substVarWasm(expr.body, name, replacement),
      };
    }
  }
}

/**
 * Sound goal-side quantifier unrolling (`forall_stride` / per-invariant `unroll`),
 * matching `smt-x64.ts` and `smt-arm64.ts`: splits `[lo, hi)` into `[lo, max(lo, hi - stride))`
 * plus `stride` guarded tail instances `[hi - stride, hi)`.
 */
function unrollForallGoalsWasm(expr: SpecExpr, stride: number): SpecExpr {
  switch (expr.op) {
    case "quant": {
      const strideLit = u64LitWasm(stride);
      const prefixHi: SpecExpr = {
        op: "ite",
        cond: { op: "cmp", cmpOp: "ule", a: strideLit, b: expr.hi },
        thenExpr: { op: "bin", binOp: "sub", a: expr.hi, b: strideLit },
        elseExpr: expr.lo,
      };
      if (expr.quant === "exists") {
        const prefix: SpecExpr = {
          op: "quant",
          quant: "exists",
          varName: expr.varName,
          lo: expr.lo,
          hi: prefixHi,
          body: unrollForallGoalsWasm(expr.body, stride),
        };
        const parts: SpecExpr[] = [prefix];
        for (let k = 0; k < stride; k++) {
          const at: SpecExpr = {
            op: "bin",
            binOp: "sub",
            a: { op: "bin", binOp: "add", a: expr.hi, b: u64LitWasm(k) },
            b: strideLit,
          };
          const inRange: SpecExpr = {
            op: "and",
            args: [
              { op: "cmp", cmpOp: "ule", a: expr.lo, b: at },
              { op: "cmp", cmpOp: "ult", a: at, b: expr.hi },
            ],
          };
          parts.push({ op: "and", args: [inRange, substVarWasm(expr.body, expr.varName, at)] });
        }
        return { op: "or", args: parts };
      }
      const prefix: SpecExpr = {
        op: "quant",
        quant: "forall",
        varName: expr.varName,
        lo: expr.lo,
        hi: prefixHi,
        body: unrollForallGoalsWasm(expr.body, stride),
      };
      const parts: SpecExpr[] = [prefix];
      for (let k = 0; k < stride; k++) {
        const at: SpecExpr = {
          op: "bin",
          binOp: "sub",
          a: { op: "bin", binOp: "add", a: expr.hi, b: u64LitWasm(k) },
          b: strideLit,
        };
        const inRange: SpecExpr = {
          op: "and",
          args: [
            { op: "cmp", cmpOp: "ule", a: expr.lo, b: at },
            { op: "cmp", cmpOp: "ult", a: at, b: expr.hi },
          ],
        };
        parts.push({ op: "or", args: [{ op: "not", x: inRange }, substVarWasm(expr.body, expr.varName, at)] });
      }
      return { op: "and", args: parts };
    }
    case "and":
      return { op: "and", args: expr.args.map((a) => unrollForallGoalsWasm(a, stride)) };
    case "or":
      return { op: "or", args: expr.args.map((a) => unrollForallGoalsWasm(a, stride)) };
    case "not":
      return { op: "not", x: unrollForallGoalsWasm(expr.x, stride) };
    case "ite":
      return {
        op: "ite",
        cond: unrollForallGoalsWasm(expr.cond, stride),
        thenExpr: unrollForallGoalsWasm(expr.thenExpr, stride),
        elseExpr: unrollForallGoalsWasm(expr.elseExpr, stride),
      };
    case "bin":
      return { op: "bin", binOp: expr.binOp, a: unrollForallGoalsWasm(expr.a, stride), b: unrollForallGoalsWasm(expr.b, stride) };
    case "cmp":
      return { op: "cmp", cmpOp: expr.cmpOp, a: unrollForallGoalsWasm(expr.a, stride), b: unrollForallGoalsWasm(expr.b, stride) };
    default:
      return expr;
  }
}

export function resolveWasmFuncBody(
  mod: WasmDecodedModule,
  funcSelector: string,
): { ok: true; body: WasmDecodedCodeBody; funcType: WasmFuncType; funcIndex: number } | { ok: false; message: string } {
  let importedFuncs = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if ((mod.imports[i] as (typeof mod.imports)[number]).desc.kind === "func") importedFuncs += 1;
  }
  let exportMatch = -1;
  for (let i = 0; i < mod.exports.length; i++) {
    const ex = mod.exports[i] as (typeof mod.exports)[number];
    if (ex.kind === "func" && ex.name === funcSelector) {
      exportMatch = ex.index;
      break;
    }
  }
  const isNumeric = /^[0-9]+$/.test(funcSelector);
  const numericMatch = isNumeric ? Number(funcSelector) : -1;
  if (exportMatch >= 0 && isNumeric && exportMatch !== numericMatch) {
    return {
      ok: false,
      message: `ambiguous wasm function selector '${funcSelector}': matches both export '${funcSelector}' (func ${String(exportMatch)}) and numeric index ${String(numericMatch)}`,
    };
  }
  const chosenIdx = exportMatch >= 0 ? exportMatch : numericMatch;
  if (chosenIdx < 0) {
    return { ok: false, message: `wasm function '${funcSelector}' not found` };
  }
  const defIdx = chosenIdx - importedFuncs;
  if (defIdx < 0 || defIdx >= mod.codes.length || defIdx >= mod.functions.length) {
    if (exportMatch >= 0) {
      return { ok: false, message: `exported function '${funcSelector}' is an import, not a defined body` };
    }
    return { ok: false, message: `wasm function '${funcSelector}' not found` };
  }
  const typeIdx = mod.functions[defIdx] as number;
  const funcType = mod.types[typeIdx];
  if (funcType === undefined) {
    return { ok: false, message: `wasm function '${funcSelector}' has invalid type index ${String(typeIdx)}` };
  }
  return { ok: true, body: mod.codes[defIdx] as WasmDecodedCodeBody, funcType, funcIndex: chosenIdx };
}

const MAX_PURE_IF_DIAMOND_INSNS = 48;

function isPureIfDiamondMnemonic(m: string): boolean {
  return (
    m === "nop" || m === "drop" ||
    m === "local.get" || m === "local.set" || m === "local.tee" ||
    m === "i32.const" || m === "i64.const" ||
    m === "i32.eqz" || m === "i64.eqz" || m === "i32.clz" || m === "i32.ctz" || m === "i64.ctz" ||
    m === "i32.wrap_i64" || m === "i64.extend_i32_u" || m === "i64.extend_i32_s" ||
    m === "i32.add" || m === "i32.sub" || m === "i32.mul" || m === "i32.and" || m === "i32.or" || m === "i32.xor" ||
    m === "i32.shl" || m === "i32.shr_u" || m === "i32.shr_s" ||
    m === "i64.add" || m === "i64.sub" || m === "i64.mul" || m === "i64.and" || m === "i64.or" || m === "i64.xor" ||
    m === "i64.shl" || m === "i64.shr_u" || m === "i64.shr_s" ||
    m === "i32.eq" || m === "i32.ne" || m === "i32.lt_s" || m === "i32.lt_u" || m === "i32.gt_s" || m === "i32.gt_u" ||
    m === "i32.le_s" || m === "i32.le_u" || m === "i32.ge_s" || m === "i32.ge_u" ||
    m === "i64.eq" || m === "i64.ne" || m === "i64.lt_s" || m === "i64.lt_u" || m === "i64.gt_s" || m === "i64.gt_u" ||
    m === "i64.le_s" || m === "i64.le_u" || m === "i64.ge_s" || m === "i64.ge_u"
  );
}

function stackValStructurallyEqual(a: StackVal, b: StackVal): boolean {
  if (a.type !== b.type || a.expr !== b.expr) return false;
  if (a.lanes === undefined && b.lanes === undefined) return true;
  if (a.lanes === undefined || b.lanes === undefined || a.lanes.length !== b.lanes.length) return false;
  for (let i = 0; i < a.lanes.length; i++) {
    if (a.lanes[i] !== b.lanes[i]) return false;
  }
  return true;
}

function isScalarUnlanedStackVal(v: StackVal): boolean {
  return (v.type === "i32" || v.type === "i64") && v.lanes === undefined;
}

/**
 * Exact, side-effect-free `ite`-merge for short straight-line Wasm `if ... [else ...] end` diamonds.
 * Avoids 2^N symbolic path blowup on sequential scalar bitmask / local-update guards while
 * preserving exact bitvector semantics and exact `selectArms` path-coverage feasibility queries.
 */
function tryMergePureWasmIfDiamond(
  st: WasmSymState,
  curIdx: number,
  insns: readonly WasmInsn[],
  cfg: CfgMap,
  stopIndices: Set<number>,
  memBytes: U65,
  funcResultCount: number,
  modTypes: readonly WasmFuncType[],
  prefix: string,
  isMemory64: boolean,
  fpModel: WasmFpModel,
  conditionalMode: boolean,
  relyGuarantee: WasmRelyGuaranteeSpec | null,
  wasmCallees: ReadonlyMap<number, WasmCalleeSummaryHint> | null,
  modGlobals: readonly WasmGlobalEntry[] = [],
  rgResolvedEnv: WasmRgResolvedEnv | null = null,
): { matched: false } | { matched: true; result: { ok: true; next: WasmSymState[] } | { ok: false; code: string; message: string } } {
  const ins = insns[curIdx] as WasmInsn;
  const endIdx = cfg.endOf.get(curIdx);
  if (endIdx === undefined || st.stack.length < 1) return { matched: false };
  if (endIdx - curIdx > MAX_PURE_IF_DIAMOND_INSNS) return { matched: false };
  const elseIdx = cfg.elseOf.get(curIdx) ?? -1;
  const ar = resolveBlockArity(ins, modTypes);
  if (!ar.ok || (ar.arity !== 0 && ar.arity !== 1)) return { matched: false };
  const arity = ar.arity;

  const thenInsns: number[] = [];
  const elseInsns: number[] = [];
  for (let k = curIdx + 1; k < endIdx; k++) {
    if (stopIndices.has(k)) return { matched: false };
    if (k === elseIdx) continue;
    const kins = insns[k] as WasmInsn;
    const km = kins.mnemonic;
    if (!isPureIfDiamondMnemonic(km)) return { matched: false };
    // Refuse merging any diamond that touches a non-scalar / lane-backed (e.g. v128) local.
    if (km === "local.get" || km === "local.set" || km === "local.tee") {
      if (kins.imm.kind !== "u32") return { matched: false };
      const lv = st.locals[kins.imm.value];
      if (lv === undefined || !isScalarUnlanedStackVal(lv)) return { matched: false };
    }
    if (!isWasmStructuralDelimiter(kins.opcode)) {
      if (elseIdx < 0 || k < elseIdx) thenInsns.push(kins.offset);
      else elseInsns.push(kins.offset);
    }
  }

  const cond = st.stack[st.stack.length - 1] as StackVal;
  if (cond.type !== "i32") return { matched: false };
  const baseStack = st.stack.slice(0, st.stack.length - 1);
  const expectedHeight = baseStack.length + arity;

  // Run then-arm [curIdx + 1 .. thenEnd)
  const thenEnd = elseIdx >= 0 ? elseIdx : endIdx;
  let tSt = cloneState(st);
  tSt.stack = baseStack.slice();
  const prevTrapLen = tSt.trapChecks.length;
  for (let k = curIdx + 1; k < thenEnd; k++) {
    const r = stepWasmInsn(
      tSt, k, insns, cfg, memBytes, funcResultCount, modTypes, prefix, isMemory64,
      false, false, "main", false, fpModel, conditionalMode, relyGuarantee, wasmCallees, modGlobals, rgResolvedEnv,
    );
    if (!r.ok) return { matched: true, result: r };
    if (r.next.length !== 1) return { matched: false };
    tSt = r.next[0] as WasmSymState;
    if (tSt.trapChecks.length !== prevTrapLen || tSt.loc.kind !== "at") return { matched: false };
    if (!internStepState(tSt, tSt.path.length, prevTrapLen, prefix, isMemory64)) {
      return { matched: true, result: { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during execution" } };
    }
  }
  if (tSt.stack.length !== expectedHeight) return { matched: false };

  // Run else-arm [elseIdx + 1 .. endIdx) on a state that inherits tSt's SSA decls/asserts/cache/budget so temp IDs stay unique.
  let fSt = cloneState(st);
  fSt.stack = baseStack.slice();
  fSt.extraDecls = tSt.extraDecls.slice();
  fSt.extraAsserts = tSt.extraAsserts.slice();
  fSt.termCache = new Map<string, string>(tSt.termCache);
  fSt.nextFillId = tSt.nextFillId;
  fSt.termBudget = { remaining: tSt.termBudget.remaining };
  if (elseIdx >= 0) {
    for (let k = elseIdx + 1; k < endIdx; k++) {
      const r = stepWasmInsn(
        fSt, k, insns, cfg, memBytes, funcResultCount, modTypes, prefix, isMemory64,
        false, false, "main", false, fpModel, conditionalMode, relyGuarantee, wasmCallees, modGlobals, rgResolvedEnv,
      );
      if (!r.ok) return { matched: true, result: r };
      if (r.next.length !== 1) return { matched: false };
      fSt = r.next[0] as WasmSymState;
      if (fSt.trapChecks.length !== prevTrapLen || fSt.loc.kind !== "at") return { matched: false };
      if (!internStepState(fSt, fSt.path.length, prevTrapLen, prefix, isMemory64)) {
        return { matched: true, result: { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during execution" } };
      }
    }
  }
  if (fSt.stack.length !== expectedHeight) return { matched: false };
  if (fSt.mem !== tSt.mem || fSt.locals.length !== tSt.locals.length) return { matched: false };

  // Ensure every changed local and optional result is scalar i32/i64 (never lane-backed / v128),
  // using full structural comparison (including `lanes`) so lane-backed v128 values with empty `expr`
  // can never appear equal across arms.
  for (let li = 0; li < tSt.locals.length; li++) {
    const tl = tSt.locals[li] as StackVal;
    const fl = fSt.locals[li] as StackVal;
    if (tl.type !== fl.type) return { matched: false };
    if (!stackValStructurallyEqual(tl, fl) && (!isScalarUnlanedStackVal(tl) || !isScalarUnlanedStackVal(fl))) {
      return { matched: false };
    }
  }
  if (arity === 1) {
    const tr = tSt.stack[expectedHeight - 1] as StackVal;
    const fr = fSt.stack[expectedHeight - 1] as StackVal;
    if (tr.type !== fr.type || !isScalarUnlanedStackVal(tr) || !isScalarUnlanedStackVal(fr)) {
      return { matched: false };
    }
  }

  // Merge into one exact symbolic state using hash-consed `ite`s.
  const merged = cloneState(fSt);
  const elseCond = "(= " + cond.expr + " " + bv32(0) + ")";
  const condTrue = "(not " + elseCond + ")";
  merged.selectConds.push({
    image_offset: ins.offset,
    insn_index: curIdx,
    condExpr: condTrue,
    declCount: merged.extraDecls.length,
  });
  if (!merged.overApproximated) {
    merged.selectArms.push({
      image_offset: ins.offset,
      arm: 0,
      cond: elseCond,
      declCount: merged.extraDecls.length,
      assertCount: merged.extraAsserts.length,
      pathSnapshot: merged.path.slice(),
      insns: elseInsns,
    });
    merged.selectArms.push({
      image_offset: ins.offset,
      arm: 1,
      cond: condTrue,
      declCount: merged.extraDecls.length,
      assertCount: merged.extraAsserts.length,
      pathSnapshot: merged.path.slice(),
      insns: thenInsns,
    });
  } else {
    merged.approxArms.push({ image_offset: ins.offset, arm: 0 });
    merged.approxArms.push({ image_offset: ins.offset, arm: 1 });
  }

  for (let li = 0; li < tSt.locals.length; li++) {
    const tl = tSt.locals[li] as StackVal;
    const fl = fSt.locals[li] as StackVal;
    if (!stackValStructurallyEqual(tl, fl)) {
      const sh = shareWasmExpr(merged, tl.type, "(ite " + condTrue + " " + tl.expr + " " + fl.expr + ")", prefix);
      if (sh === null) {
        return { matched: true, result: { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" } };
      }
      merged.locals[li] = { type: tl.type, expr: sh };
    }
  }
  merged.stack = baseStack.slice();
  if (arity === 1) {
    const tr = tSt.stack[expectedHeight - 1] as StackVal;
    const fr = fSt.stack[expectedHeight - 1] as StackVal;
    if (stackValStructurallyEqual(tr, fr)) {
      merged.stack.push(tr);
    } else {
      const sh = shareWasmExpr(merged, tr.type, "(ite " + condTrue + " " + tr.expr + " " + fr.expr + ")", prefix);
      if (sh === null) {
        return { matched: true, result: { ok: false, code: "prove-term-budget", message: "wasm32 symbolic term size budget exceeded" } };
      }
      merged.stack.push({ type: tr.type, expr: sh });
    }
  }
  merged.loc = { kind: "at", idx: endIdx + 1 };
  return { matched: true, result: { ok: true, next: [merged] } };
}

function stackValDeepEqual(a: StackVal, b: StackVal): boolean {
  if (a.type !== b.type || a.expr !== b.expr) return false;
  const arrEq = (x?: readonly string[], y?: readonly string[]): boolean => {
    if (x === undefined && y === undefined) return true;
    if (x === undefined || y === undefined || x.length !== y.length) return false;
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
    return true;
  };
  return arrEq(a.lanes, b.lanes) && arrEq(a.lanes16, b.lanes16) && arrEq(a.lanes32, b.lanes32) && arrEq(a.boolLanes, b.boolLanes);
}

function materializeWasmStackValExpr(v: StackVal): string {
  if (v.type !== "v128") return v.expr;
  if (v.lanes === undefined && v.lanes16 === undefined && v.lanes32 === undefined && v.boolLanes === undefined && v.expr !== "") {
    return v.expr;
  }
  return packBytesLeCompact(lanesOf(v), 0, 16);
}

function buildWasmStaticSuccs(insns: readonly WasmInsn[], cfg: CfgMap): number[][] {
  const n = insns.length;
  const succs: number[][] = new Array<number[]>(n);
  const funcEndIdx = cfg.endOf.get(-1) ?? (n - 1);
  const fstack: { kind: "func" | "block" | "loop" | "if"; startIdx: number; endIdx: number }[] = [
    { kind: "func", startIdx: -1, endIdx: funcEndIdx },
  ];
  const branchTarget = (depth: number): number | null => {
    const fi = fstack.length - 1 - depth;
    if (fi < 0) return null;
    const fr = fstack[fi]!;
    if (fr.kind === "func") return null;
    if (fr.kind === "loop") return fr.startIdx + 1;
    return fr.endIdx + 1;
  };
  for (let idx = 0; idx < n; idx++) {
    const ins = insns[idx] as WasmInsn;
    const m = ins.mnemonic;
    if (m === "unreachable" || m === "return") {
      succs[idx] = [];
    } else if (m === "block" || m === "loop") {
      const endIdx = cfg.endOf.get(idx);
      succs[idx] = idx + 1 < n ? [idx + 1] : [];
      if (endIdx !== undefined) fstack.push({ kind: m, startIdx: idx, endIdx });
    } else if (m === "if") {
      const endIdx = cfg.endOf.get(idx);
      const elseIdx = cfg.elseOf.get(idx) ?? -1;
      const out: number[] = [];
      if (idx + 1 < n) out.push(idx + 1);
      const falseTgt = elseIdx >= 0 ? elseIdx + 1 : endIdx !== undefined ? endIdx + 1 : -1;
      if (falseTgt >= 0 && falseTgt < n && (out.length === 0 || out[0] !== falseTgt)) out.push(falseTgt);
      succs[idx] = out;
      if (endIdx !== undefined) fstack.push({ kind: "if", startIdx: idx, endIdx });
    } else if (m === "else") {
      const top = fstack[fstack.length - 1];
      const next = top !== undefined ? top.endIdx + 1 : -1;
      succs[idx] = next >= 0 && next < n ? [next] : [];
    } else if (m === "end") {
      const top = fstack.pop();
      succs[idx] = top !== undefined && top.kind !== "func" && idx + 1 < n ? [idx + 1] : [];
    } else if (m === "br") {
      const tgt = ins.imm.kind === "u32" ? branchTarget(ins.imm.value) : null;
      succs[idx] = tgt !== null && tgt < n ? [tgt] : [];
    } else if (m === "br_if") {
      const out: number[] = [];
      if (idx + 1 < n) out.push(idx + 1);
      const tgt = ins.imm.kind === "u32" ? branchTarget(ins.imm.value) : null;
      if (tgt !== null && tgt < n && (out.length === 0 || out[0] !== tgt)) out.push(tgt);
      succs[idx] = out;
    } else if (m === "br_table" && ins.imm.kind === "br_table") {
      const seen = new Set<number>();
      const out: number[] = [];
      for (let t = 0; t < ins.imm.targets.length; t++) {
        const tgt = branchTarget(ins.imm.targets[t] as number);
        if (tgt !== null && tgt < n && !seen.has(tgt)) {
          seen.add(tgt);
          out.push(tgt);
        }
      }
      const defTgt = branchTarget(ins.imm.defaultTarget);
      if (defTgt !== null && defTgt < n && !seen.has(defTgt)) {
        seen.add(defTgt);
        out.push(defTgt);
      }
      succs[idx] = out;
    } else {
      succs[idx] = idx + 1 < n ? [idx + 1] : [];
    }
  }
  return succs;
}

function isPureWasmTempAssert(a: string, prefix: string): boolean {
  return a.startsWith("(= " + prefix + "_t") || a.startsWith("(forall ((fa ") || a.startsWith("(forall ((ca ");
}

function mergeWasmStackVals(
  merged: WasmSymState,
  guards: readonly string[],
  vals: readonly StackVal[],
  prefix: string,
): StackVal | null {
  const first = vals[0] as StackVal;
  let allEq = true;
  for (let i = 1; i < vals.length; i++) {
    if (!stackValDeepEqual(first, vals[i] as StackVal)) {
      allEq = false;
      break;
    }
  }
  if (allEq) return first;
  const exprs: string[] = [];
  for (let i = 0; i < vals.length; i++) exprs.push(materializeWasmStackValExpr(vals[i] as StackVal));
  const iteRes = buildCompactIteFromGuards(guards, exprs);
  if (iteRes.allSame) return { type: first.type, expr: iteRes.value };
  const sh = shareWasmExpr(merged, first.type, iteRes.expr, prefix);
  if (sh === null) return null;
  return { type: first.type, expr: sh };
}

function mergeWasmStateGroup(
  states: readonly WasmSymState[],
  prefix: string,
  isMemory64: boolean,
  funcResultCount: number,
  sharedNextId: { n: number },
  witnessSink: WasmMergedBranchWitness[],
): { ok: true; state: WasmSymState } | { ok: false; code: string; message: string } {
  if (states.length === 1) return { ok: true, state: states[0] as WasmSymState };
  const k = states.length;
  const first = states[0] as WasmSymState;

  const paths: (readonly string[])[] = [];
  const assertLists: (readonly string[])[] = [];
  for (let i = 0; i < k; i++) {
    paths.push((states[i] as WasmSymState).path);
    assertLists.push((states[i] as WasmSymState).extraAsserts);
  }
  const commonPathLen = commonStringPrefixLen(paths);
  const commonPath = first.path.slice(0, commonPathLen);
  const commonAssertLen = commonStringPrefixLen(assertLists);

  // Deduplicated union of declarations and termCache; temp defs come first so guards can reference them.
  const declSet = new Set<string>();
  const mergedDecls: string[] = [];
  const assertSet = new Set<string>();
  const mergedAsserts: string[] = [];
  const mergedCache = new Map<string, string>();
  for (let j = 0; j < commonAssertLen; j++) {
    const a = first.extraAsserts[j] as string;
    if (!assertSet.has(a)) {
      assertSet.add(a);
      mergedAsserts.push(a);
    }
  }
  for (let i = 0; i < k; i++) {
    const s = states[i] as WasmSymState;
    for (let j = 0; j < s.extraDecls.length; j++) {
      const d = s.extraDecls[j] as string;
      if (!declSet.has(d)) {
        declSet.add(d);
        mergedDecls.push(d);
      }
    }
    for (let j = commonAssertLen; j < s.extraAsserts.length; j++) {
      const a = s.extraAsserts[j] as string;
      if (isPureWasmTempAssert(a, prefix) && !assertSet.has(a)) {
        assertSet.add(a);
        mergedAsserts.push(a);
      }
    }
    for (const [ck, cv] of s.termCache.entries()) {
      if (!mergedCache.has(ck)) mergedCache.set(ck, cv);
    }
  }

  const merged = cloneState(first);
  merged.extraDecls = mergedDecls;
  merged.extraAsserts = mergedAsserts;
  merged.termCache = mergedCache;
  merged.path = commonPath.slice();
  merged.nextFillId = sharedNextId.n;

  const guards: string[] = [];
  const rems: (readonly string[])[] = [];
  let anyEmptyRem = false;
  for (let i = 0; i < k; i++) {
    const rem = (states[i] as WasmSymState).path.slice(commonPathLen);
    rems.push(rem);
    if (rem.length === 0) {
      anyEmptyRem = true;
      guards.push("true");
    } else if (rem.length === 1) {
      const sh = shareBySort(merged, "Bool", rem[0] as string, prefix);
      if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
      guards.push(sh);
    } else {
      const sh = shareBySort(merged, "Bool", "(and " + rem.join(" ") + ")", prefix);
      if (sh === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
      guards.push(sh);
    }
  }
  if (!anyEmptyRem) {
    if (k === 2 && isTrivialTwoWayTautology(rems[0] as readonly string[], rems[1] as readonly string[])) {
      // `c ∨ ¬c` simplifies to `true`; keep `commonPath` unchanged.
    } else {
      const disj = shareBySort(merged, "Bool", "(or " + guards.join(" ") + ")", prefix);
      if (disj === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
      merged.path.push(disj);
    }
  }

  // Guard any non-definitional branch-specific extraAsserts (callee ensures, NaN/bound constraints) by `g_i`.
  for (let i = 0; i < k; i++) {
    const s = states[i] as WasmSymState;
    const g = guards[i] as string;
    for (let j = commonAssertLen; j < s.extraAsserts.length; j++) {
      const a = s.extraAsserts[j] as string;
      if (isPureWasmTempAssert(a, prefix)) continue;
      const guarded = g === "true" ? a : "(=> " + g + " " + a + ")";
      if (!assertSet.has(guarded)) {
        assertSet.add(guarded);
        merged.extraAsserts.push(guarded);
        if (!chargeWasmChars(merged.termBudget, guarded.length)) {
          return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
        }
      }
    }
  }

  // Merge locals, value stack, linear memory, and optional return value(s).
  for (let li = 0; li < first.locals.length; li++) {
    const vals: StackVal[] = [];
    for (let i = 0; i < k; i++) vals.push((states[i] as WasmSymState).locals[li] as StackVal);
    const mv = mergeWasmStackVals(merged, guards, vals, prefix);
    if (mv === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
    merged.locals[li] = mv;
  }
  for (let si = 0; si < first.stack.length; si++) {
    const vals: StackVal[] = [];
    for (let i = 0; i < k; i++) vals.push((states[i] as WasmSymState).stack[si] as StackVal);
    const mv = mergeWasmStackVals(merged, guards, vals, prefix);
    if (mv === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
    merged.stack[si] = mv;
  }
  {
    const memVals: string[] = [];
    for (let i = 0; i < k; i++) memVals.push((states[i] as WasmSymState).mem);
    const iteRes = buildCompactIteFromGuards(guards, memVals);
    if (iteRes.allSame) {
      merged.mem = iteRes.value;
    } else {
      const memSort = isMemory64 ? "(Array (_ BitVec 64) (_ BitVec 8))" : "(Array (_ BitVec 32) (_ BitVec 8))";
      let hoistedMem: string | null = null;
      let hoistMatched = false;
      if (k === 2) {
        const defMap = new Map<string, string>();
        const pfxHead = "(= " + prefix + "_t";
        for (let di = 0; di < merged.extraAsserts.length; di++) {
          const d = merged.extraAsserts[di] as string;
          if (!d.startsWith(pfxHead) || !d.endsWith(")")) continue;
          const sp = d.indexOf(" ", 3);
          if (sp > 3) defMap.set(d.slice(3, sp), d.slice(sp + 1, d.length - 1));
        }
        const hoisted = tryHoistGuardedMemStore(
          guards[0] as string,
          memVals[0] as string,
          memVals[1] as string,
          (sym) => defMap.get(sym),
          (expr) => shareBySort(merged, memSort, expr, prefix),
        );
        if (hoisted.matched) {
          hoistMatched = true;
          hoistedMem = hoisted.mem;
        }
      }
      if (hoistMatched) {
        if (hoistedMem === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
        merged.mem = hoistedMem;
      } else {
        const shMem = shareBySort(merged, memSort, iteRes.expr, prefix);
        if (shMem === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
        merged.mem = shMem;
      }
    }
  }
  if (first.globals !== undefined && first.globals.size > 0) {
    const mergedGlobals = new Map<number, StackVal>();
    for (const [gIdx] of first.globals.entries()) {
      const vals: StackVal[] = [];
      for (let i = 0; i < k; i++) {
        const gs = (states[i] as WasmSymState).globals;
        const gv = gs !== undefined ? gs.get(gIdx) : undefined;
        if (gv === undefined) {
          return { ok: false, code: "prove-lower-error", message: `inconsistent global ${String(gIdx)} across CFG merge` };
        }
        vals.push(gv);
      }
      const mv = mergeWasmStackVals(merged, guards, vals, prefix);
      if (mv === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
      mergedGlobals.set(gIdx, mv);
    }
    merged.globals = mergedGlobals;
  }
  if (first.loc.kind === "returned") {
    if (funcResultCount === 1 && first.returned !== null) {
      const vals: StackVal[] = [];
      for (let i = 0; i < k; i++) vals.push((states[i] as WasmSymState).returned as StackVal);
      const mv = mergeWasmStackVals(merged, guards, vals, prefix);
      if (mv === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
      merged.returned = mv;
    } else if (funcResultCount > 1 && first.returnedValues !== undefined && first.returnedValues !== null) {
      const mergedRets: StackVal[] = [];
      for (let ri = 0; ri < funcResultCount; ri++) {
        const vals: StackVal[] = [];
        for (let i = 0; i < k; i++) vals.push(((states[i] as WasmSymState).returnedValues as StackVal[])[ri] as StackVal);
        const mv = mergeWasmStackVals(merged, guards, vals, prefix);
        if (mv === null) return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
        mergedRets.push(mv);
      }
      merged.returnedValues = mergedRets;
      merged.returned = mergedRets[0] ?? null;
    }
  }

  // Guard branch-specific trap checks by `g_i`.
  const trapLists: (readonly string[])[] = [];
  for (let i = 0; i < k; i++) trapLists.push((states[i] as WasmSymState).trapChecks);
  const commonTrapLen = commonStringPrefixLen(trapLists);
  merged.trapChecks = first.trapChecks.slice(0, commonTrapLen);
  for (let i = 0; i < k; i++) {
    const tail = (states[i] as WasmSymState).trapChecks.slice(commonTrapLen);
    if (tail.length === 0) continue;
    const conj = tail.length === 1 ? (tail[0] as string) : "(and " + tail.join(" ") + ")";
    const g = guards[i] as string;
    const guarded = g === "true" ? conj : "(=> " + g + " " + conj + ")";
    merged.trapChecks.push(guarded);
    if (!chargeWasmChars(merged.termBudget, guarded.length)) {
      return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during CFG merge" };
    }
  }

  // Merge call precondition checks, arm prefixes, and select arms with updated decl/assert counts.
  const declEnd = merged.extraDecls.length;
  const assertEnd = merged.extraAsserts.length;

  let anyCallPre = false;
  for (let i = 0; i < k; i++) {
    if ((states[i] as WasmSymState).callPrecondChecks !== undefined) {
      anyCallPre = true;
      break;
    }
  }
  if (anyCallPre) {
    const cpLists: (readonly WasmCallPrecondCheck[])[] = [];
    for (let i = 0; i < k; i++) cpLists.push((states[i] as WasmSymState).callPrecondChecks ?? []);
    const commonCpLen = commonRefPrefixLen(cpLists);
    const outCp: WasmCallPrecondCheck[] = (first.callPrecondChecks ?? []).slice(0, commonCpLen);
    const seenCp = new Set<WasmCallPrecondCheck>(outCp);
    for (let i = 0; i < k; i++) {
      const arr = (states[i] as WasmSymState).callPrecondChecks ?? [];
      for (let j = commonCpLen; j < arr.length; j++) {
        const cp = arr[j] as WasmCallPrecondCheck;
        if (seenCp.has(cp)) continue;
        seenCp.add(cp);
        outCp.push(cp);
      }
    }
    merged.callPrecondChecks = outCp;
  }

  const apLists: (readonly WasmArmPrefix[])[] = [];
  for (let i = 0; i < k; i++) apLists.push((states[i] as WasmSymState).armPrefixes);
  const commonApLen = commonRefPrefixLen(apLists);
  merged.armPrefixes = first.armPrefixes.slice(0, commonApLen);
  const seenAp = new Set<WasmArmPrefix>(merged.armPrefixes);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as WasmSymState).armPrefixes;
    for (let j = commonApLen; j < arr.length; j++) {
      const ap = arr[j] as WasmArmPrefix;
      if (seenAp.has(ap)) continue;
      seenAp.add(ap);
      merged.armPrefixes.push({ ...ap, declCount: declEnd, assertCount: assertEnd });
    }
  }

  const saLists: (readonly WasmSelectArm[])[] = [];
  for (let i = 0; i < k; i++) saLists.push((states[i] as WasmSymState).selectArms);
  const commonSaLen = commonRefPrefixLen(saLists);
  merged.selectArms = first.selectArms.slice(0, commonSaLen);
  const seenSa = new Set<WasmSelectArm>(merged.selectArms);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as WasmSymState).selectArms;
    for (let j = commonSaLen; j < arr.length; j++) {
      const sa = arr[j] as WasmSelectArm;
      if (seenSa.has(sa)) continue;
      seenSa.add(sa);
      merged.selectArms.push({ ...sa, declCount: declEnd, assertCount: assertEnd });
    }
  }

  // Sound path coverage: keep only common-prefix insns/arms on the merged spine, and emit
  // each incoming branch's exact formula + insns + arms as its own witness query.
  const insnLists: (readonly number[])[] = [];
  const armLists: (readonly ProofPathArm[])[] = [];
  for (let i = 0; i < k; i++) {
    insnLists.push((states[i] as WasmSymState).visitedInsns);
    armLists.push((states[i] as WasmSymState).takenArms);
  }
  const commonInsnsLen = commonRefPrefixLen(insnLists);
  const commonArmsLen = commonRefPrefixLen(armLists);
  merged.visitedInsns = first.visitedInsns.slice(0, commonInsnsLen);
  merged.takenArms = first.takenArms.slice(0, commonArmsLen);
  for (let i = 0; i < k; i++) {
    const s = states[i] as WasmSymState;
    const bInsns = s.visitedInsns.slice(commonInsnsLen);
    const bArms = s.takenArms.slice(commonArmsLen);
    if (!s.overApproximated && (bInsns.length > 0 || bArms.length > 0)) {
      witnessSink.push({
        insns: bInsns,
        arms: bArms,
        extraDecls: s.extraDecls.slice(),
        extraAsserts: s.extraAsserts.slice(),
        path: s.path.slice(),
      });
    } else if (s.overApproximated) {
      for (let ai = 0; ai < bArms.length; ai++) merged.approxArms.push(bArms[ai]!);
      for (let ai = 0; ai < s.approxArms.length; ai++) merged.approxArms.push(s.approxArms[ai]!);
    }
  }

  sharedNextId.n = merged.nextFillId;
  return { ok: true, state: merged };
}

function wasmStateCompatKey(s: WasmSymState, idx: number, funcResultCount: number): string {
  if (s.overApproximated || s.relaxedChoices.length > 0) return "unmergeable:" + String(idx);
  const frameSig = s.frames
    .map((f) => f.kind + ":" + String(f.startIdx) + ":" + String(f.elseIdx) + ":" + String(f.endIdx) + ":" + String(f.stackHeight) + ":" + String(f.arity))
    .join(",");
  const stackSig = s.stack.map((v) => v.type).join(",");
  const locSig = s.locals.map((v) => v.type).join(",");
  let retSig = "";
  if (s.loc.kind === "returned") {
    if (funcResultCount === 1) retSig = s.returned !== null ? s.returned.type : "none";
    else if (funcResultCount > 1) retSig = s.returnedValues !== undefined && s.returnedValues !== null ? s.returnedValues.map((v) => v.type).join(",") : "none";
  }
  return s.loc.kind + "|" + frameSig + "|" + stackSig + "|" + locSig + "|" + retSig;
}

function mergeWasmBucket(
  states: readonly WasmSymState[],
  prefix: string,
  isMemory64: boolean,
  funcResultCount: number,
  sharedNextId: { n: number },
  witnessSink: WasmMergedBranchWitness[],
): { ok: true; merged: WasmSymState[] } | { ok: false; code: string; message: string } {
  if (states.length <= 1) return { ok: true, merged: states.slice() };
  const byKey = new Map<string, WasmSymState[]>();
  const keyOrder: string[] = [];
  for (let i = 0; i < states.length; i++) {
    const s = states[i] as WasmSymState;
    const key = wasmStateCompatKey(s, i, funcResultCount);
    let grp = byKey.get(key);
    if (grp === undefined) {
      grp = [s];
      byKey.set(key, grp);
      keyOrder.push(key);
    } else {
      grp.push(s);
    }
  }
  const out: WasmSymState[] = [];
  for (let i = 0; i < keyOrder.length; i++) {
    const grp = byKey.get(keyOrder[i] as string) as WasmSymState[];
    const res = mergeWasmStateGroup(grp, prefix, isMemory64, funcResultCount, sharedNextId, witnessSink);
    if (!res.ok) return res;
    out.push(res.state);
  }
  return { ok: true, merged: out };
}

function runWasmAcyclic(
  insns: readonly WasmInsn[],
  cfg: CfgMap,
  start: WasmSymState,
  stopIndices: Set<number>,
  memBytes: U65,
  funcResultCount: number,
  modTypes: readonly WasmFuncType[],
  prefix: string,
  isMemory64: boolean = false,
  allowThreads: boolean = false,
  interferenceHavoc: boolean = false,
  blockingContext: WasmThreadsBlockingContext = "main",
  mem0IsShared: boolean = false,
  fpModel: WasmFpModel = "refuse",
  conditionalMode: boolean = false,
  relyGuarantee: WasmRelyGuaranteeSpec | null = null,
  wasmCallees: ReadonlyMap<number, WasmCalleeSummaryHint> | null = null,
  modGlobals: readonly WasmGlobalEntry[] = [],
  rgResolvedEnv: WasmRgResolvedEnv | null = null,
):
  | {
      ok: true;
      exits: WasmSymState[];
      unconditionalInsns: number[];
      mergedBranchWitnesses: WasmMergedBranchWitness[];
    }
  | { ok: false; code: string; message: string } {
  const unconditionalInsns: number[] = [];
  const mergedBranchWitnesses: WasmMergedBranchWitness[] = [];

  if (!allowThreads && !mem0IsShared && start.relaxedChoices.length === 0 && start.loc.kind === "at") {
    const staticSuccs = buildWasmStaticSuccs(insns, cfg);
    const dag = analyzeAcyclicCfg(
      start.loc.idx,
      (idx) => staticSuccs[idx] ?? [],
      (idx) => stopIndices.has(idx),
      MAX_PATH_STATES,
    );
    if (dag.isDag && dag.pathCount > MAX_PATH_STATES) {
      const rankOf = dag.topoRank;
      const sharedNextId = { n: start.nextFillId };
      const buckets = new Map<number, { states: WasmSymState[]; maxSteps: number }>();
      const stopBuckets = new Map<number, WasmSymState[]>();
      const returnedBucket: WasmSymState[] = [];
      const trappedBucket: WasmSymState[] = [];
      buckets.set(start.loc.idx, { states: [start], maxSteps: 0 });
      let queuedStates = 1;

      while (buckets.size > 0) {
        let bestIdx = -1;
        let bestRank = Number.POSITIVE_INFINITY;
        for (const idx of buckets.keys()) {
          const r = rankOf.get(idx) ?? Number.POSITIVE_INFINITY;
          if (r < bestRank) {
            bestRank = r;
            bestIdx = idx;
          }
        }
        const entry = buckets.get(bestIdx) as { states: WasmSymState[]; maxSteps: number };
        buckets.delete(bestIdx);
        queuedStates -= entry.states.length;

        const mergedRes = mergeWasmBucket(entry.states, prefix, isMemory64, funcResultCount, sharedNextId, mergedBranchWitnesses);
        if (!mergedRes.ok) return mergedRes;
        const activeList = mergedRes.merged;

        for (let ai = 0; ai < activeList.length; ai++) {
          const st = activeList[ai] as WasmSymState;
          const idx = bestIdx;
          if (idx < 0 || idx >= insns.length) {
            return { ok: false, code: "prove-invalid-target", message: `wasm pc ${String(idx)} outside instruction stream [0, ${String(insns.length)})` };
          }
          if (entry.maxSteps >= MAX_ACYCLIC_STEPS) {
            return {
              ok: false,
              code: "prove-step-limit",
              message: `wasm acyclic symbolic execution exceeded ${String(MAX_ACYCLIC_STEPS)} steps near insn index ${String(idx)} (add an intermediate cutpoint in proof.json)`,
            };
          }
          const curIns = insns[idx] as WasmInsn;
          if (!isWasmStructuralDelimiter(curIns.opcode) && !st.overApproximated) {
            st.visitedInsns.push(curIns.offset);
            if (st.path.length === 0) unconditionalInsns.push(curIns.offset);
          }
          st.nextFillId = sharedNextId.n;
          const prevPathLen = st.path.length;
          const prevTrapLen = st.trapChecks.length;
          let stepped: { ok: true; next: WasmSymState[] } | { ok: false; code: string; message: string };
          if (curIns.mnemonic === "if" && st.relaxedChoices.length === 0) {
            const mergedIf = tryMergePureWasmIfDiamond(
              st,
              idx,
              insns,
              cfg,
              stopIndices,
              memBytes,
              funcResultCount,
              modTypes,
              prefix,
              isMemory64,
              fpModel,
              conditionalMode,
              relyGuarantee,
              wasmCallees,
              modGlobals,
              rgResolvedEnv,
            );
            if (mergedIf.matched) {
              stepped = mergedIf.result;
            } else {
              stepped = stepWasmInsn(
                st,
                idx,
                insns,
                cfg,
                memBytes,
                funcResultCount,
                modTypes,
                prefix,
                isMemory64,
                allowThreads,
                interferenceHavoc,
                blockingContext,
                mem0IsShared,
                fpModel,
                conditionalMode,
                relyGuarantee,
                wasmCallees,
                modGlobals,
                rgResolvedEnv,
              );
            }
          } else {
            stepped = stepWasmInsn(
              st,
              idx,
              insns,
              cfg,
              memBytes,
              funcResultCount,
              modTypes,
              prefix,
              isMemory64,
              allowThreads,
              interferenceHavoc,
              blockingContext,
              mem0IsShared,
              fpModel,
              conditionalMode,
              relyGuarantee,
              wasmCallees,
              modGlobals,
              rgResolvedEnv,
            );
          }
          if (!stepped.ok) return stepped;
          const nextSteps = entry.maxSteps + 1;
          for (let i = 0; i < stepped.next.length; i++) {
            const ns = stepped.next[i] as WasmSymState;
            if (ns.nextFillId > sharedNextId.n) sharedNextId.n = ns.nextFillId;
            ns.nextFillId = sharedNextId.n;
            if (!internStepState(ns, prevPathLen, prevTrapLen, prefix, isMemory64)) {
              return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during execution" };
            }
            if (ns.nextFillId > sharedNextId.n) sharedNextId.n = ns.nextFillId;
            if (ns.loc.kind === "returned") {
              returnedBucket.push(ns);
              continue;
            }
            if (ns.loc.kind === "trapped") {
              trappedBucket.push(ns);
              continue;
            }
            const nextIdx = ns.loc.idx;
            if (nextIdx < 0 || nextIdx >= insns.length) {
              return { ok: false, code: "prove-invalid-target", message: `wasm pc ${String(nextIdx)} outside instruction stream [0, ${String(insns.length)})` };
            }
            if (stopIndices.has(nextIdx)) {
              const stopIns = insns[nextIdx] as WasmInsn;
              if (!isWasmStructuralDelimiter(stopIns.opcode) && !ns.overApproximated) {
                ns.visitedInsns.push(stopIns.offset);
                if (ns.path.length === 0) unconditionalInsns.push(stopIns.offset);
              }
              let sb = stopBuckets.get(nextIdx);
              if (sb === undefined) {
                sb = [ns];
                stopBuckets.set(nextIdx, sb);
              } else {
                sb.push(ns);
              }
              continue;
            }
            let b = buckets.get(nextIdx);
            if (b === undefined) {
              b = { states: [ns], maxSteps: nextSteps };
              buckets.set(nextIdx, b);
            } else {
              b.states.push(ns);
              if (nextSteps > b.maxSteps) b.maxSteps = nextSteps;
            }
            queuedStates += 1;
            if (queuedStates > MAX_MERGED_FRONTIER_STATES) {
              return { ok: false, code: "prove-path-limit", message: `wasm merged symbolic frontier exceeded ${String(MAX_MERGED_FRONTIER_STATES)} states` };
            }
          }
        }
      }

      const exits: WasmSymState[] = [];
      if (returnedBucket.length > 0) {
        const retMerged = mergeWasmBucket(returnedBucket, prefix, isMemory64, funcResultCount, sharedNextId, mergedBranchWitnesses);
        if (!retMerged.ok) return retMerged;
        for (let i = 0; i < retMerged.merged.length; i++) exits.push(retMerged.merged[i] as WasmSymState);
      }
      if (trappedBucket.length > 0) {
        const trapMerged = mergeWasmBucket(trappedBucket, prefix, isMemory64, funcResultCount, sharedNextId, mergedBranchWitnesses);
        if (!trapMerged.ok) return trapMerged;
        for (let i = 0; i < trapMerged.merged.length; i++) exits.push(trapMerged.merged[i] as WasmSymState);
      }
      for (const [, sb] of stopBuckets.entries()) {
        const stopMerged = mergeWasmBucket(sb, prefix, isMemory64, funcResultCount, sharedNextId, mergedBranchWitnesses);
        if (!stopMerged.ok) return stopMerged;
        for (let i = 0; i < stopMerged.merged.length; i++) exits.push(stopMerged.merged[i] as WasmSymState);
      }
      return { ok: true, exits, unconditionalInsns, mergedBranchWitnesses };
    }
  }
  const work: { st: WasmSymState; steps: number; seen: Set<number> }[] = [{ st: start, steps: 0, seen: new Set<number>() }];
  const exits: WasmSymState[] = [];
  while (work.length > 0) {
    const item = work.pop() as { st: WasmSymState; steps: number; seen: Set<number> };
    const st = item.st;
    if (st.loc.kind === "returned" || st.loc.kind === "trapped") {
      exits.push(st);
      continue;
    }
    const idx = st.loc.idx;
    if (idx < 0 || idx >= insns.length) {
      return { ok: false, code: "prove-invalid-target", message: `wasm pc ${String(idx)} outside instruction stream [0, ${String(insns.length)})` };
    }
    const curIns = insns[idx] as WasmInsn;
    if (item.steps > 0 && stopIndices.has(idx)) {
      if (!isWasmStructuralDelimiter(curIns.opcode) && !st.overApproximated) {
        st.visitedInsns.push(curIns.offset);
        if (st.path.length === 0) unconditionalInsns.push(curIns.offset);
      }
      exits.push(st);
      continue;
    }
    if (item.seen.has(idx)) {
      return {
        ok: false,
        code: "prove-missing-invariant",
        message: `wasm cycle reached insn index ${String(idx)} with no loop invariant in proof.json`,
      };
    }
    if (item.steps >= MAX_ACYCLIC_STEPS) {
      return {
        ok: false,
        code: "prove-step-limit",
        message: `wasm acyclic symbolic execution exceeded ${String(MAX_ACYCLIC_STEPS)} steps near insn index ${String(idx)} (add an intermediate cutpoint in proof.json)`,
      };
    }
    if (!isWasmStructuralDelimiter(curIns.opcode) && !st.overApproximated) {
      st.visitedInsns.push(curIns.offset);
      if (st.path.length === 0) unconditionalInsns.push(curIns.offset);
    }
    const nextSeen = new Set<number>(item.seen);
    nextSeen.add(idx);
    const prevPathLen = st.path.length;
    const prevTrapLen = st.trapChecks.length;
    let stepped: { ok: true; next: WasmSymState[] } | { ok: false; code: string; message: string };
    if (curIns.mnemonic === "if" && !allowThreads && !mem0IsShared && st.relaxedChoices.length === 0) {
      const mergedIf = tryMergePureWasmIfDiamond(
        st,
        idx,
        insns,
        cfg,
        stopIndices,
        memBytes,
        funcResultCount,
        modTypes,
        prefix,
        isMemory64,
        fpModel,
        conditionalMode,
        relyGuarantee,
        wasmCallees,
        modGlobals,
        rgResolvedEnv,
      );
      if (mergedIf.matched) {
        stepped = mergedIf.result;
      } else {
        stepped = stepWasmInsn(
          st,
          idx,
          insns,
          cfg,
          memBytes,
          funcResultCount,
          modTypes,
          prefix,
          isMemory64,
          allowThreads,
          interferenceHavoc,
          blockingContext,
          mem0IsShared,
          fpModel,
          conditionalMode,
          relyGuarantee,
          wasmCallees,
          modGlobals,
          rgResolvedEnv,
        );
      }
    } else {
      stepped = stepWasmInsn(
        st,
        idx,
        insns,
        cfg,
        memBytes,
        funcResultCount,
        modTypes,
        prefix,
        isMemory64,
        allowThreads,
        interferenceHavoc,
        blockingContext,
        mem0IsShared,
        fpModel,
        conditionalMode,
        relyGuarantee,
        wasmCallees,
        modGlobals,
        rgResolvedEnv,
      );
    }
    if (!stepped.ok) return stepped;
    for (let i = 0; i < stepped.next.length; i++) {
      const ns = stepped.next[i] as WasmSymState;
      if (!internStepState(ns, prevPathLen, prevTrapLen, prefix, isMemory64)) {
        return { ok: false, code: "prove-term-budget", message: "wasm symbolic term size budget exceeded during execution" };
      }
      work.push({ st: ns, steps: item.steps + 1, seen: nextSeen });
      if (work.length + exits.length > MAX_PATH_STATES) {
        return { ok: false, code: "prove-path-limit", message: `wasm symbolic path count exceeded ${String(MAX_PATH_STATES)}` };
      }
    }
  }
  return { ok: true, exits, unconditionalInsns, mergedBranchWitnesses };
}

function wasmTypeMatchesSpecSort(wasmType: WasmSymType, sort: SpecSort): boolean {
  if (sort === "v128" || sort === "vec4f" || sort === "vec2d") return wasmType === "v128";
  if (wasmType === "v128") return false;
  if (sort === "f32") return wasmType === "f32";
  if (sort === "f64") return wasmType === "f64";
  if (wasmType === "f32" || wasmType === "f64") return false;
  if (sort === "u64") return wasmType === "i64";
  // u8, u16, u32, bool must bind an i32 wasm value (never silently narrow i64 or v128).
  return wasmType === "i32";
}

export function parseCanonicalWasmRetIndex(loc: string): number | null {
  if (!loc.startsWith("ret")) return null;
  const rest = loc.slice(3);
  if (rest.length === 0 || !/^(?:0|[1-9][0-9]*)$/.test(rest)) return null;
  const idx = Number(rest);
  return Number.isInteger(idx) && idx >= 0 && idx < MAX_LOCALS ? idx : null;
}

export function buildWasmBindings(
  spec: RoutineSpec,
  hints: ProofHints | null,
  paramCount: number,
  resultTypes: readonly WasmSymType[],
  localTypes: readonly WasmSymType[],
  isMemory64: boolean = false,
): { ok: true; paramBindings: Map<string, string>; retBindings: Map<string, string>; retExprs: Map<string, SpecExpr> } | { ok: false; code: string; message: string } {
  const resultCount = resultTypes.length;
  const hintParamMap = new Map<string, string>();
  const hintRetMap = new Map<string, string>();
  const retExprs = new Map<string, SpecExpr>();
  if (hints !== null) {
    for (let i = 0; i < hints.regBindings.length; i++) {
      const rb = hints.regBindings[i] as ProofHints["regBindings"][number];
      if (rb.minusReg !== undefined && rb.minusReg !== null) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `parameter '${rb.param}': 'minus_reg' delta bindings are only supported for linux-x86_64`,
        };
      }
      hintParamMap.set(rb.param, rb.reg);
    }
    for (let i = 0; i < hints.retBindings.length; i++) {
      const rb = hints.retBindings[i] as ProofHints["retBindings"][number];
      if (rb.minusParam !== undefined && rb.minusParam !== null) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `result '${rb.result}': 'minus_param' delta bindings are only supported for linux-x86_64`,
        };
      }
      hintRetMap.set(rb.result, rb.loc);
    }
    if (hints.retExprs !== undefined && hints.retExprs.length > 0) {
      if (spec.contractId !== null) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: "ret_exprs is forbidden on contract-backed routines",
        };
      }
      for (let i = 0; i < hints.retExprs.length; i++) {
        const re = hints.retExprs[i] as (typeof hints.retExprs)[number];
        retExprs.set(re.result, re.expr);
      }
    }
  }

  const paramBindings = new Map<string, string>();
  const usedLocals = new Map<number, string>();
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const hintLoc = hintParamMap.get(p.name);
    let chosen: string;
    if (hintLoc !== undefined) {
      chosen = hintLoc;
    } else if (i < paramCount) {
      chosen = "local" + String(i);
    } else {
      return {
        ok: false,
        code: "prove-abi-overflow",
        message: `parameter '${p.name}' at index ${String(i)} exceeds wasm function parameter count (${String(paramCount)}) and has no explicit binding`,
      };
    }
    if (chosen.startsWith("local")) {
      // Security Review Finding 6: reject leading-zero aliases (e.g. `local01`) and check uniqueness by numeric index!
      const idx = parseCanonicalWasmLocalIndex(chosen);
      if (idx === null || idx >= paramCount) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `parameter '${p.name}' bound to invalid or out-of-range wasm local '${chosen}' (valid canonical locals: local0..local${String(Math.max(0, paramCount - 1))})`,
        };
      }
      const prev = usedLocals.get(idx);
      if (prev !== undefined) {
        return {
          ok: false,
          code: "prove-duplicate-reg-binding",
          message: `wasm local 'local${String(idx)}' is bound to multiple parameters ('${prev}' and '${p.name}')`,
        };
      }
      const expectedPtrType = isMemory64 ? "i64" : "i32";
      if (p.kind === "ptr" && localTypes[idx] !== expectedPtrType) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `${isMemory64 ? "wasm64" : "wasm32"} pointer parameter '${p.name}' requires an ${expectedPtrType} local, got '${String(localTypes[idx])}'`,
        };
      }
      if ((p.kind === "int" || p.kind === "float") && !wasmTypeMatchesSpecSort(localTypes[idx] as WasmSymType, p.sort)) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `parameter '${p.name}' of sort '${p.sort}' cannot bind wasm local 'local${String(idx)}' of type '${String(localTypes[idx])}'`,
        };
      }
      usedLocals.set(idx, p.name);
      chosen = "local" + String(idx);
    } else if (isMemory64 ? parseWasmU64Hex(chosen) === null : parseWasmU32Hex(chosen) === null) {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `invalid or >${isMemory64 ? "u64" : "u32"} wasm parameter binding '${chosen}' for '${p.name}'`,
      };
    }
    paramBindings.set(p.name, chosen);
  }

  const retBindings = new Map<string, string>();
  const usedRets = new Map<string, string>();
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    if (retExprs.has(r.name)) {
      if (hintRetMap.has(r.name)) {
        return {
          ok: false,
          code: "prove-duplicate-reg-binding",
          message: `result '${r.name}' cannot appear in both ret_bindings and ret_exprs`,
        };
      }
      continue;
    }
    const hintLoc = hintRetMap.get(r.name);
    let chosen: string;
    if (hintLoc !== undefined) {
      chosen = hintLoc;
    } else if (i < resultCount) {
      chosen = "ret" + String(i);
    } else {
      return {
        ok: false,
        code: "prove-abi-overflow",
        message: `result '${r.name}' at index ${String(i)} exceeds wasm function result count (${String(resultCount)}) and has no explicit return binding`,
      };
    }
    const retIdx = parseCanonicalWasmRetIndex(chosen);
    if (retIdx !== null) {
      if (resultCount < 1) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `result '${r.name}' bound to '${chosen}' on a void wasm function`,
        };
      }
      if (retIdx >= resultCount) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `result '${r.name}' bound to out-of-range wasm return slot '${chosen}' (function has ${String(resultCount)} result(s))`,
        };
      }
      const retType = resultTypes[retIdx] as WasmSymType;
      if (!wasmTypeMatchesSpecSort(retType, r.sort)) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `result '${r.name}' of sort '${r.sort}' cannot bind wasm '${chosen}' of type '${retType}'`,
        };
      }
      chosen = "ret" + String(retIdx);
    } else {
      const idx = parseCanonicalWasmLocalIndex(chosen);
      if (idx === null || idx >= localTypes.length) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `result '${r.name}' bound to invalid or out-of-range wasm return local '${chosen}'`,
        };
      }
      const locType = localTypes[idx] as WasmSymType;
      if (!wasmTypeMatchesSpecSort(locType, r.sort)) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `result '${r.name}' of sort '${r.sort}' cannot bind wasm local 'local${String(idx)}' of type '${locType}'`,
        };
      }
      chosen = "local" + String(idx);
    }
    const prevRet = usedRets.get(chosen);
    if (prevRet !== undefined) {
      return {
        ok: false,
        code: "prove-duplicate-reg-binding",
        message: `wasm return location '${chosen}' is bound to multiple results ('${prevRet}' and '${r.name}')`,
      };
    }
    usedRets.set(chosen, r.name);
    retBindings.set(r.name, chosen);
  }
  return { ok: true, paramBindings, retBindings, retExprs };
}

function makeVc(name: string, kind: SmtVcKind, lines: string[], qfPartsLines?: string[][], exactConjunctSplit?: boolean): SmtVc {
  const smt2 = lines.join("\n") + "\n";
  let qfParts: string[] | undefined = undefined;
  if (qfPartsLines !== undefined && qfPartsLines.length > 0) {
    const built: string[] = [];
    let okLen = true;
    for (let i = 0; i < qfPartsLines.length; i++) {
      const q = (qfPartsLines[i] as string[]).join("\n") + "\n";
      if (q.length > MAX_VC_CHARS) {
        okLen = false;
        break;
      }
      built.push(q);
    }
    if (okLen) qfParts = built;
  }
  return { name, kind, smt2, qfParts, exactConjunctSplit: exactConjunctSplit === true && qfParts !== undefined ? true : undefined, sha256: sha256Text(smt2) };
}

function wasmByteSpanRefToU64Expr(ref: SpecByteSpanRef, params: readonly SpecParam[]): SpecExpr {
  if (ref.kind === "const") {
    const lo = ref.value >>> 0;
    const hi = Math.floor(ref.value / 4_294_967_296) >>> 0;
    return { op: "lit", sort: "u64", raw: String(ref.value), value: { lo, hi, bit64: 0 }, boolValue: false };
  }
  const pRef: SpecExpr = { op: "param", name: ref.name };
  for (let i = 0; i < params.length; i++) {
    const p = params[i] as SpecParam;
    if (p.name === ref.name && p.kind === "int" && p.sort !== "u64") {
      return { op: "zext", target: "u64", x: pRef };
    }
  }
  return pRef;
}

export function emitWasm32ProofVcs(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  eraseOnly: boolean = false,
  options?: WasmProveOptions,
): VcEmitResult {
  return emitWasmProofVcsImpl(
    moduleBytes,
    funcSelector,
    spec,
    hints,
    eraseOnly,
    false,
    false,
    "single-thread-atomics",
    "main",
    options?.fpModel ?? "refuse",
    normalizeWasmFeatures(options?.features),
  );
}

export function emitWasm64ProofVcs(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  eraseOnly: boolean = false,
  options?: WasmProveOptions,
): VcEmitResult {
  return emitWasmProofVcsImpl(
    moduleBytes,
    funcSelector,
    spec,
    hints,
    eraseOnly,
    true,
    false,
    "single-thread-atomics",
    "main",
    options?.fpModel ?? "refuse",
    normalizeWasmFeatures(options?.features),
  );
}

export function emitWasm32ThreadsProofVcs(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  eraseOnly: boolean = false,
  options?: WasmThreadsProveOptions,
): VcEmitResult {
  return emitWasmProofVcsImpl(
    moduleBytes,
    funcSelector,
    spec,
    hints,
    eraseOnly,
    false,
    true,
    options?.concurrencyModel ?? "single-thread-atomics",
    options?.blockingContext ?? "main",
    options?.fpModel ?? "refuse",
    normalizeWasmFeatures(options?.features),
    options?.ownership ?? null,
    options?.ownershipSha256 ?? null,
    options?.relyGuarantee ?? null,
    options?.relyGuaranteeSha256 ?? null,
  );
}

export function emitWasm64ThreadsProofVcs(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  eraseOnly: boolean = false,
  options?: WasmThreadsProveOptions,
): VcEmitResult {
  return emitWasmProofVcsImpl(
    moduleBytes,
    funcSelector,
    spec,
    hints,
    eraseOnly,
    true,
    true,
    options?.concurrencyModel ?? "single-thread-atomics",
    options?.blockingContext ?? "main",
    options?.fpModel ?? "refuse",
    normalizeWasmFeatures(options?.features),
    options?.ownership ?? null,
    options?.ownershipSha256 ?? null,
    options?.relyGuarantee ?? null,
    options?.relyGuaranteeSha256 ?? null,
  );
}

function emitWasmProofVcsImpl(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  eraseOnly: boolean,
  isMemory64: boolean,
  allowThreads: boolean,
  concurrencyModel: WasmThreadsConcurrencyModel = "single-thread-atomics",
  blockingContext: WasmThreadsBlockingContext = "main",
  fpModel: WasmFpModel = "refuse",
  wasmFeatures: WasmFeatureSet = EMPTY_WASM_FEATURES,
  ownership: WasmOwnershipSpec | null = null,
  ownershipSha256: string | null = null,
  relyGuarantee: WasmRelyGuaranteeSpec | null = null,
  relyGuaranteeSha256: string | null = null,
): VcEmitResult {
  const interferenceHavoc = allowThreads && concurrencyModel === "interference-havoc";
  const conditionalMode = allowThreads && isConditionalConcurrencyModel(concurrencyModel);
  const allowSharedMem = interferenceHavoc || conditionalMode;
  const targetName = allowThreads
    ? (isMemory64 ? "wasm64-threads" : "wasm32-threads")
    : (isMemory64 ? "wasm64" : "wasm32");
  const seenParams = new Set<string>();
  for (let i = 0; i < spec.params.length; i++) {
    const nm = (spec.params[i] as { name: string }).name;
    if (seenParams.has(nm)) return { ok: false, code: "spec-invalid", message: `duplicate parameter name '${nm}'` };
    seenParams.add(nm);
  }
  const seenReturns = new Set<string>();
  for (let i = 0; i < spec.returns.length; i++) {
    const nm = (spec.returns[i] as { name: string }).name;
    if (seenReturns.has(nm)) return { ok: false, code: "spec-invalid", message: `duplicate return name '${nm}'` };
    seenReturns.add(nm);
  }
  const seenFolds = new Set<string>();
  for (let i = 0; i < spec.folds.length; i++) {
    const nm = (spec.folds[i] as { name: string }).name;
    if (seenFolds.has(nm)) return { ok: false, code: "spec-invalid", message: `duplicate fold name '${nm}'` };
    seenFolds.add(nm);
  }
  const seenLets = new Set<string>();
  for (let i = 0; i < spec.lets.length; i++) {
    const nm = (spec.lets[i] as { name: string }).name;
    if (seenLets.has(nm)) return { ok: false, code: "spec-invalid", message: `duplicate let name '${nm}'` };
    seenLets.add(nm);
  }
  if (hints !== null && hints.target !== targetName) {
    return { ok: false, code: "hints-unsupported-target", message: `${targetName} prover requires hints.target '${targetName}', got '${hints.target}'` };
  }

  const validated = validateWasmModuleBytes(moduleBytes, { simd: true, memory64: isMemory64, threads: allowThreads, features: wasmFeatures });
  if (!validated.ok) {
    return { ok: false, code: "prove-invalid-module", message: `invalid ${targetName} module (${validated.code}): ${validated.message}` };
  }
  const decoded = decodeWasmModule(moduleBytes, { simd: true, memory64: isMemory64, threads: allowThreads, features: wasmFeatures });
  if (!decoded.ok) {
    return { ok: false, code: "prove-decode-failed", message: decoded.message };
  }
  const mod = decoded.module;
  let memPages = 0;
  let memPagesHi = 0;
  let hasMemory0 = false;
  let mem0Is64 = false;
  let mem0IsShared = false;
  for (let i = 0; i < mod.imports.length; i++) {
    const im = mod.imports[i] as (typeof mod.imports)[number];
    if (im.desc.kind === "memory") {
      if (im.desc.memoryType.limits.shared === true) {
        if (!allowSharedMem) {
          return {
            ok: false,
            code: "prove-shared-memory-unsupported",
            message: "Phase 1 single-thread-atomics prover strictly refuses shared linear memory modules (pass --concurrency-model interference-havoc, disjoint-regions, or rely-guarantee)",
          };
        }
        mem0IsShared = true;
      }
      if (!hasMemory0) {
        hasMemory0 = true;
        mem0Is64 = im.desc.memoryType.limits.memory64 === true;
        memPages = im.desc.memoryType.limits.min;
        memPagesHi = im.desc.memoryType.limits.minHi ?? 0;
      }
      if (!isMemory64 && im.desc.memoryType.limits.memory64 === true) {
        return { ok: false, code: "prove-unsupported-target", message: "wasm64 (memory64) modules are not supported by the wasm32 prover" };
      }
    }
  }
  for (let i = 0; i < mod.memories.length; i++) {
    const lim = (mod.memories[i] as (typeof mod.memories)[number]).limits;
    if (lim.shared === true) {
      if (!allowSharedMem) {
        return {
          ok: false,
          code: "prove-shared-memory-unsupported",
          message: "Phase 1 single-thread-atomics prover strictly refuses shared linear memory modules (pass --concurrency-model interference-havoc, disjoint-regions, or rely-guarantee)",
        };
      }
      mem0IsShared = true;
    }
    if (!hasMemory0) {
      hasMemory0 = true;
      mem0Is64 = lim.memory64 === true;
      memPages = lim.min;
      memPagesHi = lim.minHi ?? 0;
    }
    if (!isMemory64 && lim.memory64 === true) {
      return { ok: false, code: "prove-unsupported-target", message: "wasm64 (memory64) modules are not supported by the wasm32 prover" };
    }
  }
  if (relyGuarantee !== null && concurrencyModel !== "rely-guarantee") {
    return {
      ok: false,
      code: "prove-rg-model-mismatch",
      message: `relyGuarantee option is only valid with concurrencyModel 'rely-guarantee' (got '${concurrencyModel}')`,
    };
  }
  const resolved = resolveWasmFuncBody(mod, funcSelector);
  if (!resolved.ok) {
    return { ok: false, code: "prove-func-not-found", message: resolved.message };
  }
  let conditionalAssumptions: string[] | null = null;
  if (conditionalMode) {
    if (ownership === null) {
      return {
        ok: false,
        code: "prove-ownership-required",
        message: `--concurrency-model ${concurrencyModel} requires --ownership <path.json>`,
      };
    }
    const ownProfile = isMemory64 ? WASM64_THREADS_PROFILE : WASM32_THREADS_PROFILE;
    const ownRes = verifyWasmThreadsOwnership(mod, ownership, ownProfile, {
      extraRootFuncIndices: [resolved.funcIndex],
    });
    if (!ownRes.ok) {
      return {
        ok: false,
        code: "prove-ownership-violation",
        message: `ownership partition check failed (${ownRes.code}): ${ownRes.message}`,
      };
    }
    if (concurrencyModel === "rely-guarantee") {
      if (relyGuarantee === null) {
        return {
          ok: false,
          code: "prove-rg-required",
          message: "--concurrency-model rely-guarantee requires --rely-guarantee <path.json>",
        };
      }
    }
    conditionalAssumptions = [];
    for (let i = 0; i < ownRes.assumptions.length; i++) {
      conditionalAssumptions.push(ownRes.assumptions[i] as string);
    }
    conditionalAssumptions.push(
      concurrencyModel === "rely-guarantee"
        ? (relyGuarantee !== null && relyGuarantee.relations.length > 0
          ? "concurrent threads and host obey declared zerolang-wasm-rg-v1 single-cell and two-cell rely-guarantee invariants on atomic_only regions"
          : "concurrent threads and host obey declared zerolang-wasm-rg-v1 rely-guarantee invariants on atomic_only regions")
        : "concurrent threads and host obey declared zerolang-wasm-ownership-v1 disjoint-regions partition (no external mutation of thread_private or shared_ro)",
    );
  }
  if (interferenceHavoc) {
    const memClauseErr = findSharedMemClauseViolation(spec, hints);
    if (memClauseErr !== null) {
      return { ok: false, code: "prove-shared-mem-clause-unsupported", message: memClauseErr };
    }
  }
  if (isMemory64 && hasMemory0 && !mem0Is64) {
    return { ok: false, code: "prove-unsupported-target", message: "wasm64 prover requires a memory64 linear memory (got memory32)" };
  }
  const memBytes = wasmMemPagesToBytesU65(memPages >>> 0, memPagesHi >>> 0);
  if (memBytes === null) {
    return {
      ok: false,
      code: "prove-invalid-module",
      message: "wasm64 memory initial size exceeds W3C Memory64 2^48-page (2^64-byte) architectural limit",
    };
  }
  const body = resolved.body;
  const funcType = resolved.funcType;
  if (funcType.results.length > MAX_LOCALS) {
    return { ok: false, code: "prove-local-limit", message: `wasm result count exceeds cap of ${String(MAX_LOCALS)}` };
  }
  if ((interferenceHavoc || conditionalMode) && blockingContext !== "worker") {
    for (let i = 0; i < body.insns.length; i++) {
      const ins = body.insns[i] as WasmInsn;
      if (ins.opcode === 0xfe && (ins.subOpcode === 0x01 || ins.subOpcode === 0x02)) {
        return {
          ok: false,
          code: "prove-wait-requires-worker-context",
          message: `${ins.mnemonic} cannot block on the main thread under ${concurrencyModel}: declare the module worker-only with --blocking-context worker`,
        };
      }
    }
  }

  const memSort = isMemory64 ? "(Array (_ BitVec 64) (_ BitVec 8))" : "(Array (_ BitVec 32) (_ BitVec 8))";
  const cfg = buildCfgMap(body.insns);
  if (cfg === null) {
    return { ok: false, code: "prove-decode-failed", message: "unbalanced wasm structured control flow" };
  }

  // Build local type table: params first, then declared locals (bounded by MAX_LOCALS)
  const localTypes: WasmSymType[] = [];
  for (let i = 0; i < funcType.params.length; i++) {
    const t = wasmTypeToSym(funcType.params[i] as WasmValType, fpModel);
    if (t === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled wasm param type '${String(funcType.params[i])}'` };
    localTypes.push(t);
    if (localTypes.length > MAX_LOCALS) {
      return { ok: false, code: "prove-local-limit", message: `wasm local count exceeds cap of ${String(MAX_LOCALS)}` };
    }
  }
  for (let i = 0; i < body.locals.length; i++) {
    const ld = body.locals[i] as (typeof body.locals)[number];
    const t = wasmTypeToSym(ld.valType, fpModel);
    if (t === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled wasm local type '${ld.valType}'` };
    if (ld.count < 0 || localTypes.length + ld.count > MAX_LOCALS) {
      return { ok: false, code: "prove-local-limit", message: `wasm local count exceeds cap of ${String(MAX_LOCALS)}` };
    }
    for (let k = 0; k < ld.count; k++) localTypes.push(t);
  }

  const baseHeader: string[] = ["(set-option :produce-models false)"];
  const entryLocals: StackVal[] = [];
  for (let i = 0; i < localTypes.length; i++) {
    const t = localTypes[i] as WasmSymType;
    if (i < funcType.params.length) {
      const sym = "w0_local" + String(i);
      baseHeader.push("(declare-const " + sym + " " + smtSortOfWasm(t) + ")");
      entryLocals.push({ type: t, expr: sym });
    } else {
      entryLocals.push(zeroOfType(t));
    }
  }
  baseHeader.push("(declare-const w0_mem " + memSort + ")");
  const entryParamExprs: (string | null)[] = [];
  for (let i = 0; i < funcType.params.length; i++) {
    const lv = entryLocals[i];
    const expectedAddrT: WasmSymType = isMemory64 ? "i64" : "i32";
    entryParamExprs.push(lv !== undefined && lv.type === expectedAddrT ? lv.expr : null);
  }
  const modGlobals = resolveWasmGlobals(mod, fpModel);
  const symGlobalIndices: number[] = [];
  const seenSymGlobal = new Set<number>();
  let bodyHasCall = false;
  for (let i = 0; i < body.insns.length; i++) {
    const ins = body.insns[i] as WasmInsn;
    if (ins.mnemonic === "call" || ins.mnemonic === "call_indirect" || ins.mnemonic === "return_call" || ins.mnemonic === "return_call_indirect") {
      bodyHasCall = true;
    } else if (ins.mnemonic === "global.get" && ins.imm.kind === "u32") {
      const gIdx = ins.imm.value;
      const ge = modGlobals[gIdx];
      if (ge !== undefined && ge.symType !== null && ge.constVal === null && !seenSymGlobal.has(gIdx)) {
        seenSymGlobal.add(gIdx);
        symGlobalIndices.push(gIdx);
      }
    }
  }
  const entryGlobals = symGlobalIndices.length > 0 ? new Map<number, StackVal>() : undefined;
  if (entryGlobals !== undefined) {
    for (let i = 0; i < symGlobalIndices.length; i++) {
      const gIdx = symGlobalIndices[i] as number;
      const ge = modGlobals[gIdx] as WasmGlobalEntry;
      const sym = "w0_global_" + String(gIdx);
      baseHeader.push("(declare-const " + sym + " " + smtSortOfWasm(ge.symType as WasmSymType) + ")");
      entryGlobals.set(gIdx, { type: ge.symType as WasmSymType, expr: sym });
    }
  }
  let conditionalPostHavoc: WasmConditionalPostHavoc | null = null;
  if (conditionalMode && ownership !== null) {
    baseHeader.push("(declare-const w_other_mem " + memSort + ")");
    const tidLoc = ownership.tidParam < funcType.params.length ? entryLocals[ownership.tidParam] : undefined;
    conditionalPostHavoc = {
      ownership,
      tidExpr: tidLoc !== undefined && (tidLoc.type === "i32" || tidLoc.type === "i64") ? tidLoc.expr : null,
      tidIsI64: tidLoc !== undefined && tidLoc.type === "i64",
      havocMem: "w_other_mem",
      paramExprs: entryParamExprs,
    };
  }

  const resultTypes: WasmSymType[] = [];
  for (let i = 0; i < funcType.results.length; i++) {
    const rt = wasmTypeToSym(funcType.results[i] as WasmValType, fpModel);
    if (rt === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled wasm result type '${String(funcType.results[i])}'` };
    resultTypes.push(rt);
  }

  const bindings = buildWasmBindings(spec, hints, funcType.params.length, resultTypes, localTypes, isMemory64);
  if (!bindings.ok) return bindings;
  const { paramBindings, retBindings, retExprs } = bindings;

  // Resolve dynamic base_param / len_param / bound_param references for rely-guarantee specs
  // and validate invariants against the declared ownership partition.
  let rgResolvedEnv: WasmRgResolvedEnv | null = null;
  if (conditionalMode && concurrencyModel === "rely-guarantee" && relyGuarantee !== null && ownership !== null) {
    const invBaseExpr = new Map<string, string | null>();
    const invBaseLocalIdx = new Map<string, number | null>();
    const invLenExpr = new Map<string, string | null>();
    const relBoundExpr = new Map<string, string | null>();
    const relBoundRawExpr = new Map<string, string | null>();
    const relBoundRawBits = new Map<string, 32 | 64>();
    const expectedAddrType: WasmSymType = isMemory64 ? "i64" : "i32";

    const resolveParamRef = (
      ref: string,
      expectedType: WasmSymType,
      contextLabel: string,
    ): { ok: true; localIdx: number; expr: string } | { ok: false; message: string } => {
      let localIdx: number | null = null;
      const boundLoc = paramBindings.get(ref);
      if (boundLoc !== undefined) {
        localIdx = parseCanonicalWasmLocalIndex(boundLoc);
      } else {
        localIdx = parseCanonicalWasmLocalIndex(ref);
      }
      if (localIdx === null || localIdx < 0 || localIdx >= funcType.params.length) {
        return {
          ok: false,
          message: `${contextLabel} references unknown wasm parameter '${ref}'`,
        };
      }
      const actualType = localTypes[localIdx];
      if (actualType !== expectedType) {
        return {
          ok: false,
          message: `${contextLabel} parameter '${ref}' has wasm type '${String(actualType)}', expected '${expectedType}'`,
        };
      }
      return { ok: true, localIdx, expr: (entryLocals[localIdx] as StackVal).expr };
    };

    for (let i = 0; i < relyGuarantee.invariants.length; i++) {
      const inv = relyGuarantee.invariants[i]!;
      if (inv.baseParam !== null) {
        const res = resolveParamRef(inv.baseParam, expectedAddrType, `rely-guarantee invariant '${inv.name}' base_param`);
        if (!res.ok) return { ok: false, code: "prove-rg-invalid", message: res.message };
        invBaseExpr.set(inv.name, res.expr);
        invBaseLocalIdx.set(inv.name, res.localIdx);
      } else {
        invBaseExpr.set(inv.name, null);
        invBaseLocalIdx.set(inv.name, null);
      }
      if (inv.lenParam !== null) {
        const res = resolveParamRef(inv.lenParam, expectedAddrType, `rely-guarantee invariant '${inv.name}' len_param`);
        if (!res.ok) return { ok: false, code: "prove-rg-invalid", message: res.message };
        invLenExpr.set(inv.name, res.expr);
      } else {
        invLenExpr.set(inv.name, null);
      }
    }

    for (let i = 0; i < relyGuarantee.relations.length; i++) {
      const rel = relyGuarantee.relations[i]!;
      if (rel.boundParam !== null) {
        let cellWidth: 1 | 2 | 4 | 8 = 4;
        for (let k = 0; k < relyGuarantee.invariants.length; k++) {
          if (relyGuarantee.invariants[k]!.name === rel.left) {
            cellWidth = relyGuarantee.invariants[k]!.width;
            break;
          }
        }
        const expectedBoundType: WasmSymType = cellWidth === 8 ? "i64" : "i32";
        const rawBits: 32 | 64 = cellWidth === 8 ? 64 : 32;
        const res = resolveParamRef(rel.boundParam, expectedBoundType, `rely-guarantee relation '${rel.name}' bound_param`);
        if (!res.ok) return { ok: false, code: "prove-rg-invalid", message: res.message };
        const narrowedExpr =
          cellWidth === 1
            ? `((_ extract 7 0) ${res.expr})`
            : cellWidth === 2
              ? `((_ extract 15 0) ${res.expr})`
              : res.expr;
        relBoundExpr.set(rel.name, narrowedExpr);
        relBoundRawExpr.set(rel.name, res.expr);
        relBoundRawBits.set(rel.name, rawBits);
      } else {
        relBoundExpr.set(rel.name, null);
        relBoundRawExpr.set(rel.name, null);
      }
    }

    rgResolvedEnv = {
      invBaseExpr,
      invBaseLocalIdx,
      invLenExpr,
      relBoundExpr,
      relBoundRawExpr,
      relBoundRawBits,
    };
    const rgValid = validateRgInvariantsAgainstOwnership(relyGuarantee, ownership, rgResolvedEnv);
    if (!rgValid.ok) {
      return { ok: false, code: "prove-rg-invalid", message: rgValid.message };
    }
  }

  // Resolve invariant offsets (accepts insn index OR byte offset inside body.insns!)
  const invByIdx = new Map<number, HintInvariant>();
  const stopIndices = new Set<number>();
  if (hints !== null) {
    if (hints.invariants.length > MAX_CUTPOINTS) {
      return {
        ok: false,
        code: "prove-cutpoint-limit",
        message: `wasm cutpoint count (${String(hints.invariants.length)}) exceeds cap of ${String(MAX_CUTPOINTS)}`,
      };
    }
    for (let i = 0; i < hints.invariants.length; i++) {
      const inv = hints.invariants[i] as HintInvariant;
      let matchedIdx = -1;
      for (let j = 0; j < body.insns.length; j++) {
        const ins = body.insns[j] as WasmInsn;
        if (ins.offset === inv.offset) { matchedIdx = j; break; }
      }
      if (matchedIdx < 0 && inv.offset >= 0 && inv.offset < body.insns.length) {
        matchedIdx = inv.offset;
      }
      if (matchedIdx < 0) {
        return { ok: false, code: "hints-invalid", message: `wasm invariant offset ${String(inv.offset)} did not match any instruction` };
      }
      if (invByIdx.has(matchedIdx)) {
        return { ok: false, code: "hints-invalid", message: `duplicate wasm invariant at instruction index ${String(matchedIdx)}` };
      }
      invByIdx.set(matchedIdx, inv);
      stopIndices.add(matchedIdx);
    }
  }

  const termBudget = { remaining: MAX_TERM_CHARS };
  const execTermBudget = { remaining: MAX_EXEC_TERM_CHARS };
  const funcEndIdx = cfg.endOf.get(-1) ?? (body.insns.length - 1);
  const entryState: WasmSymState = {
    loc: { kind: "at", idx: 0 },
    locals: entryLocals.slice(),
    ...(entryGlobals !== undefined ? { globals: new Map<number, StackVal>(entryGlobals) } : {}),
    stack: [],
    frames: [{ kind: "func", startIdx: -1, elseIdx: -1, endIdx: funcEndIdx, stackHeight: 0, arity: funcType.results.length }],
    mem: "w0_mem",
    path: [],
    extraDecls: [],
    extraAsserts: [],
    trapChecks: [],
    visitedInsns: [],
    takenArms: [],
    armPrefixes: [],
    selectArms: [],
    approxArms: [],
    branchTrace: [],
    selectConds: [],
    relaxedChoices: [],
    sharedNanSyms: [],
    initialMemLoads: [],
    overApproximated: false,
    exactSnapshot: null,
    returned: null,
    nextFillId: 0,
    termBudget: execTermBudget,
    termCache: new Map<string, string>(),
  };

  const spanDecls: string[] = [];
  const spanAsserts: string[] = [];
  const ctxBase: WasmLowerCtx = {
    spec,
    isMemory64,
    entryLocals,
    entryMem: "w0_mem",
    memBytes,
    curState: entryState,
    paramBindings,
    retBindings,
    retExprs,
    letTerms: new Map<string, string>(),
    vars: new Map<string, string>(),
    quantAddrs: new Map<string, string>(),
    activeQuants: [],
    guardConds: [],
    nextQuantId: { n: 0 },
    quantPrefix: "",
    accTerm: null,
    elemTerm: null,
    foldFnNames: new Map<string, string>(),
    divNonZeroObligations: [],
    termBudget,
    spanDecls,
    spanAsserts,
    spanTermCache: new Map<string, string>(),
    ptrSpanCache: new Map<string, { term: string; okSym: string | null }>(),
    nextSpanId: { n: 0 },
    conditionalPostHavoc,
  };

  const preAsserts: string[] = [];
  // Security Review MED DoS (at 8dd3fc88): pre-lower and hash-cons every pointer parameter's
  // arithmetic `spanExpr` ONCE into `baseHeader` (`wspan_N` / `wspok_N`) and `preAsserts`,
  // charging `termBudget` before allocating so deep or repeated span checks stay O(N).
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind === "ptr" && p.spanExpr !== null) {
      const memo = resolveMemoizedPtrSpan(p, ctxBase);
      if (memo === null) {
        return termBudget.remaining < 0
          ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering spanExpr for parameter '${p.name}'` }
          : { ok: false, code: "prove-lower-error", message: `cannot lower spanExpr for parameter '${p.name}'` };
      }
    }
  }
  let flushedSpanDecls = 0;
  let flushedSpanAsserts = 0;
  const flushBaseSpanTerms = (): void => {
    while (flushedSpanDecls < spanDecls.length) {
      baseHeader.push(spanDecls[flushedSpanDecls] as string);
      flushedSpanDecls += 1;
    }
    while (flushedSpanAsserts < spanAsserts.length) {
      preAsserts.push(spanAsserts[flushedSpanAsserts] as string);
      flushedSpanAsserts += 1;
    }
  };
  flushBaseSpanTerms();
  const preOblVcs: { name: string; premiseCount: number | null; includeFoldNames?: ReadonlySet<string> | "all"; goal: string }[] = [];
  const foldOblVcs: { name: string; reqStage: number | null; includeFoldNames: ReadonlySet<string> | "all"; goal: string }[] = [];
  const foldAxiomAssertNameByIndex = new Map<number, string>();
  const usedFolds = collectUsedFoldNames(spec, hints);
  const foldEarliestReq = computeFoldEarliestRequiresUse(spec);
  const wasmPostFolds: { index: number; fold: SpecFold; cntTerm: string; baseTerm: string; ptrParam: SpecParam | null; base2Term: string | null; ptr2Param: SpecParam | null }[] = [];
  const emitWasmFoldMemCheck = (
    ptrParam: SpecParam | null,
    baseTerm: string,
    cntTerm: string,
    elemWidth: 1 | 2 | 4 | 8,
    fCtx: WasmLowerCtx,
  ): string | null => {
    const endOff128 = elemWidth === 1
      ? "((_ zero_extend 64) " + cntTerm + ")"
      : "(bvmul ((_ zero_extend 64) " + cntTerm + ") " + bv128Int(elemWidth) + ")";
    const base128 = isMemory64
      ? "((_ zero_extend 64) " + baseTerm + ")"
      : "((_ zero_extend 96) " + baseTerm + ")";
    const endAddr128 = "(bvadd " + base128 + " " + endOff128 + ")";
    const memCheck = "(bvule " + endAddr128 + " ((_ zero_extend 63) " + memBytesBv65(memBytes) + "))";
    if (!chargeWasmChars(fCtx.termBudget, memCheck.length)) return null;
    const checks: string[] = [memCheck];
    if (!appendPtrSpanChecks(ptrParam, endOff128, fCtx, checks)) return null;
    return checks.length === 1 ? (checks[0] as string) : "(and " + checks.join(" ") + ")";
  };
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i] as SpecFold;
    if (!usedFolds.has(f.name)) continue;
    const reqStage = foldEarliestReq.get(f.name) ?? null;
    const ptrBind = paramBindings.get(f.ptr);
    const ptrParam = findParam(spec, f.ptr);
    if (ptrBind === undefined || ptrParam === null || ptrParam.kind !== "ptr") {
      return { ok: false, code: "prove-binding-error", message: `fold '${f.name}' missing pointer binding '${f.ptr}'` };
    }
    const baseTerm = isMemory64
      ? readLocalAs(entryLocals, ptrBind, "u64", true)
      : readLocalAs(entryLocals, ptrBind, "u32", false);
    if (baseTerm === null) {
      return { ok: false, code: "prove-binding-error", message: `fold '${f.name}' cannot read pointer base '${f.ptr}'` };
    }
    const ptr2Name = f.ptr2 ?? null;
    let base2Term: string | null = null;
    let ptr2Param: SpecParam | null = null;
    if (ptr2Name !== null) {
      const ptr2Bind = paramBindings.get(ptr2Name);
      ptr2Param = findParam(spec, ptr2Name);
      if (ptr2Bind === undefined || ptr2Param === null || ptr2Param.kind !== "ptr") {
        return { ok: false, code: "prove-binding-error", message: `fold '${f.name}' missing secondary pointer binding '${ptr2Name}'` };
      }
      base2Term = isMemory64
        ? readLocalAs(entryLocals, ptr2Bind, "u64", true)
        : readLocalAs(entryLocals, ptr2Bind, "u32", false);
      if (base2Term === null) {
        return { ok: false, code: "prove-binding-error", message: `fold '${f.name}' cannot read secondary pointer base '${ptr2Name}'` };
      }
    }
    const cntOblBefore = ctxBase.divNonZeroObligations.length;
    const cntExpr = foldCountSpecExpr(f);
    const cntRaw = lowerWasmExpr(cntExpr, ctxBase);
    if (cntRaw === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering fold '${f.name}' count` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' count` };
    }
    const cntSort = exprSort(cntExpr, spec, ctxBase);
    const cntTerm = coerceBv(cntRaw, sortWidth(cntSort), 64);
    const cntFoldNames = collectFoldsReferencedByPremiseStage(spec, cntExpr, reqStage);
    flushBaseSpanTerms();
    if (ctxBase.divNonZeroObligations.length > cntOblBefore) {
      const added = ctxBase.divNonZeroObligations.slice(cntOblBefore);
      foldOblVcs.push({
        name: "vc_fold_count_defined_" + String(i),
        reqStage,
        includeFoldNames: cntFoldNames,
        goal: added.length === 1 ? (added[0] as string) : "(and " + added.join(" ") + ")",
      });
    }
    // Emit `count < UINT64_MAX` as a proof obligation (never an assumption in `preAsserts`)
    // so expression-valued fold counts cannot silently exclude failing inputs from the proof domain.
    foldOblVcs.push({
      name: "vc_fold_count_bound_" + String(i),
      reqStage,
      includeFoldNames: cntFoldNames,
      goal: "(bvult " + cntTerm + " #xffffffffffffffff)",
    });
    if (foldMemKind(f) === "post") {
      wasmPostFolds.push({ index: i, fold: f, cntTerm, baseTerm, ptrParam, base2Term, ptr2Param });
      continue;
    }
    const fnName = "wfold_" + String(i);
    ctxBase.foldFnNames.set(f.name, fnName);
    baseHeader.push("(declare-fun " + fnName + " ((_ BitVec 64)) " + smtSortOf(f.sort) + ")");
    const initOblBefore = ctxBase.divNonZeroObligations.length;
    const initTerm = lowerWasmExpr(f.init, ctxBase);
    if (initTerm === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering fold '${f.name}' init` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' init` };
    }
    flushBaseSpanTerms();
    if (ctxBase.divNonZeroObligations.length > initOblBefore) {
      const added = ctxBase.divNonZeroObligations.slice(initOblBefore);
      foldOblVcs.push({
        name: "vc_fold_init_defined_" + String(i),
        reqStage,
        includeFoldNames: "all",
        goal: added.length === 1 ? (added[0] as string) : "(and " + added.join(" ") + ")",
      });
    }
    foldAxiomAssertNameByIndex.set(preAsserts.length, f.name);
    preAsserts.push("(= (" + fnName + " " + bv64Int(0) + ") " + initTerm + ")");
    const elemWidth = foldElemWidth(f.elem);
    const stepIdx = "wfn_" + String(i);
    const stepOff64 = elemWidth === 1 ? stepIdx : "(bvmul " + stepIdx + " " + bv64Int(elemWidth) + ")";
    const stepOffAddr = isMemory64 ? stepOff64 : "((_ extract 31 0) " + stepOff64 + ")";
    const memCheck1 = emitWasmFoldMemCheck(ptrParam, baseTerm, cntTerm, elemWidth, ctxBase);
    if (memCheck1 === null) {
      return { ok: false, code: "prove-term-budget", message: `term size budget exceeded while checking fold '${f.name}' bounds` };
    }
    flushBaseSpanTerms();
    foldOblVcs.push({ name: "vc_fold_bounds_" + String(i), reqStage, includeFoldNames: cntFoldNames, goal: memCheck1 });
    if (base2Term !== null) {
      const memCheck2 = emitWasmFoldMemCheck(ptr2Param, base2Term, cntTerm, elemWidth, ctxBase);
      if (memCheck2 === null) {
        return { ok: false, code: "prove-term-budget", message: `term size budget exceeded while checking fold '${f.name}' ptr2 bounds` };
      }
      flushBaseSpanTerms();
      foldOblVcs.push({ name: "vc_fold_bounds2_" + String(i), reqStage, includeFoldNames: cntFoldNames, goal: memCheck2 });
    }
    ctxBase.accTerm = "(" + fnName + " " + stepIdx + ")";
    ctxBase.elemTerm = loadMem("w0_mem", "(bvadd " + baseTerm + " " + stepOffAddr + ")", elemWidth, isMemory64);
    ctxBase.elem2Term = base2Term !== null ? loadMem("w0_mem", "(bvadd " + base2Term + " " + stepOffAddr + ")", elemWidth, isMemory64) : null;
    ctxBase.idxTerm = stepIdx;
    ctxBase.accSort = f.sort;
    ctxBase.elemSort = foldElemSort(f.elem);
    const stepOblBefore = ctxBase.divNonZeroObligations.length;
    ctxBase.activeQuants.push({ smtVar: stepIdx, smtSort: "(_ BitVec 64)", inRange: "(bvult " + stepIdx + " " + cntTerm + ")" });
    const stepTerm = lowerWasmExpr(f.step, ctxBase);
    ctxBase.activeQuants.pop();
    ctxBase.accTerm = null;
    ctxBase.elemTerm = null;
    ctxBase.elem2Term = null;
    ctxBase.idxTerm = null;
    ctxBase.accSort = null;
    ctxBase.elemSort = null;
    if (stepTerm === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering fold '${f.name}' step` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' step` };
    }
    flushBaseSpanTerms();
    if (ctxBase.divNonZeroObligations.length > stepOblBefore) {
      const added = ctxBase.divNonZeroObligations.slice(stepOblBefore);
      foldOblVcs.push({
        name: "vc_fold_step_defined_" + String(i),
        reqStage,
        includeFoldNames: "all",
        goal: added.length === 1 ? (added[0] as string) : "(and " + added.join(" ") + ")",
      });
    }
    foldAxiomAssertNameByIndex.set(preAsserts.length, f.name);
    preAsserts.push(
      "(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + cntTerm + ") (= (" + fnName + " (bvadd " + stepIdx + " " + bv64Int(1) + ")) " + stepTerm + ")))",
    );
  }
  let preAssertChars = 0;
  for (let i = 0; i < preAsserts.length; i++) preAssertChars += (preAsserts[i] as string).length + 10;
  const pushPreAssertBounded = (term: string, label: string): { ok: true } | { ok: false; code: string; message: string } => {
    preAssertChars += term.length + 10;
    if (preAssertChars > MAX_PRE_ASSERTS_CHARS) {
      return { ok: false, code: "prove-term-budget", message: `shared premise budget (${String(MAX_PRE_ASSERTS_CHARS)} chars) exceeded at ${label}` };
    }
    preAsserts.push(term);
    return { ok: true };
  };
  // Security Review Finding 2: share `spec.lets` as declared SMT constants (`let_i`) so chained lets stay O(N).
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i] as (typeof spec.lets)[number];
    const oblsBefore = ctxBase.divNonZeroObligations.length;
    const t = lowerWasmExpr(l.expr, ctxBase);
    if (t === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering let '${l.name}'` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower let '${l.name}'` };
    }
    flushBaseSpanTerms();
    if (ctxBase.divNonZeroObligations.length > oblsBefore) {
      const added = ctxBase.divNonZeroObligations.slice(oblsBefore);
      preOblVcs.push({
        name: "vc_let_defined_" + String(i),
        premiseCount: preAsserts.length,
        goal: added.length === 1 ? (added[0] as string) : "(and " + added.join(" ") + ")",
      });
    }
    const letSym = "let_" + String(i);
    baseHeader.push("(declare-const " + letSym + " " + smtSortOf(l.sort) + ")");
    const pushedLet = pushPreAssertBounded("(= " + letSym + " " + t + ")", `let '${l.name}'`);
    if (!pushedLet.ok) return pushedLet;
    ctxBase.letTerms.set(l.name, letSym);
  }
  const preAssertsBeforeRequiresCount = preAsserts.length;
  const neededReqStages = new Set<number>();
  for (let i = 0; i < foldOblVcs.length; i++) {
    const stg = foldOblVcs[i]!.reqStage;
    if (stg !== null && stg >= 0) neededReqStages.add(stg);
  }
  const reqPrefixLens = new Map<number, number>();
  for (let i = 0; i < spec.requires.length; i++) {
    if (neededReqStages.has(i)) reqPrefixLens.set(i, preAsserts.length);
    const oblsBefore = ctxBase.divNonZeroObligations.length;
    const req = lowerWasmExpr(spec.requires[i] as SpecExpr, ctxBase);
    if (req === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering requires[${String(i)}]` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower requires[${String(i)}]` };
    }
    flushBaseSpanTerms();
    if (ctxBase.divNonZeroObligations.length > oblsBefore) {
      const added = ctxBase.divNonZeroObligations.slice(oblsBefore);
      preOblVcs.push({
        name: "vc_requires_defined_" + String(i),
        premiseCount: preAsserts.length,
        goal: added.length === 1 ? (added[0] as string) : "(and " + added.join(" ") + ")",
      });
    }
    const pushedReq = pushPreAssertBounded(req, `requires[${String(i)}]`);
    if (!pushedReq.ok) return pushedReq;
  }
  for (let i = 0; i < foldOblVcs.length; i++) {
    const fv = foldOblVcs[i]!;
    const premiseCount =
      fv.reqStage === null
        ? null
        : fv.reqStage < 0
          ? preAssertsBeforeRequiresCount
          : (reqPrefixLens.get(fv.reqStage) ?? preAssertsBeforeRequiresCount);
    preOblVcs.push({
      name: fv.name,
      premiseCount,
      includeFoldNames: fv.includeFoldNames,
      goal: fv.goal,
    });
  }

  // Ranked self-recursion (Floyd 1967 / Hoare 1971): bind entry rank symbol `w0_rec_rank`
  // before non-vacuity and all entry/cutpoint VCs so every recursive call site proves
  // strict unsigned well-founded decrease `calleeRank < w0_rec_rank`.
  let selfRecursiveSummary: WasmCalleeSummaryHint | null = null;
  if (hints !== null && hints.recursionRanking !== undefined && hints.recursionRanking !== null) {
    const recRank = hints.recursionRanking;
    for (const [resName, loc] of retBindings.entries()) {
      if (!/^ret[0-9]+$/.test(loc)) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `ranked recursive function result '${resName}' binding '${loc}' must reference ret0..retN, not a local`,
        };
      }
    }
    const oblsBefore = ctxBase.divNonZeroObligations.length;
    const rawEntryRank = lowerWasmExpr(recRank, ctxBase);
    if (rawEntryRank === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: "term size budget exceeded while lowering recursion_ranking" }
        : { ok: false, code: "prove-lower-error", message: "cannot lower recursion_ranking" };
    }
    flushBaseSpanTerms();
    if (ctxBase.divNonZeroObligations.length > oblsBefore) {
      const added = ctxBase.divNonZeroObligations.slice(oblsBefore);
      preOblVcs.push({
        name: "vc_recursion_ranking_defined",
        premiseCount: preAsserts.length,
        goal: added.length === 1 ? (added[0] as string) : "(and " + added.join(" ") + ")",
      });
    }
    const rankSort = exprSort(recRank, spec);
    const entryRank64 = coerceBv(rawEntryRank, sortWidth(rankSort), 64);
    baseHeader.push("(declare-const w0_rec_rank (_ BitVec 64))");
    preAsserts.push("(= w0_rec_rank " + entryRank64 + ")");
    const selfParamTypes: WasmSymType[] = localTypes.slice(0, funcType.params.length);
    const selfParamBindings: { param: string; loc: string }[] = [];
    paramBindings.forEach((loc, param) => {
      selfParamBindings.push({ param, loc });
    });
    const selfRetBindings: { result: string; loc: string }[] = [];
    retBindings.forEach((loc, result) => {
      selfRetBindings.push({ result, loc });
    });
    selfRecursiveSummary = {
      funcIndex: resolved.funcIndex,
      assumed: false,
      spec,
      specSha256: "",
      hintsSha256: null,
      paramTypes: selfParamTypes,
      resultTypes: resultTypes.slice(),
      paramBindings: selfParamBindings,
      retBindings: selfRetBindings,
      recursiveRanking: recRank,
      callerEntryRankSym: "w0_rec_rank",
    };
  }

  const vcs: SmtVc[] = [];
  let totalSmtChars = 0;
  let totalSplitSmtChars = 0;
  function buildBoundedGoalSplit(
    vcName: string,
    lines: readonly string[],
    goal: string,
  ):
    | { ok: true; qfParts: string[][] | undefined; exactConjunctSplit: boolean }
    | { ok: false; code: string; message: string } {
    if (fpModel === "ieee") {
      const clauses = splitSmtTopAndClauses(goal);
      if (clauses.length <= 1) return { ok: true, qfParts: undefined, exactConjunctSplit: false };
      if (clauses.length > MAX_SPLIT_PARTS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `wasm VC '${vcName}' split conjunct count (${String(clauses.length)}) exceeds cap of ${String(MAX_SPLIT_PARTS)}`,
        };
      }
      const prefixLineCount = Math.max(0, lines.length - 2);
      const projectedLines = clauses.length * (prefixLineCount + 2);
      if (projectedLines > MAX_SPLIT_TOTAL_LINES) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `wasm VC '${vcName}' split query lines (${String(projectedLines)}) exceed cap of ${String(MAX_SPLIT_TOTAL_LINES)}`,
        };
      }
      let prefixChars = 0;
      for (let i = 0; i < prefixLineCount; i++) prefixChars += (lines[i] as string).length + 1;
      let clausesChars = 0;
      for (let i = 0; i < clauses.length; i++) clausesChars += (clauses[i] as string).length + 28;
      const projectedChars = clauses.length * prefixChars + clausesChars;
      if (projectedChars > MAX_SPLIT_TOTAL_CHARS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `wasm VC '${vcName}' split query size (${String(projectedChars)}) exceeds cap of ${String(MAX_SPLIT_TOTAL_CHARS)}`,
        };
      }
      if (totalSplitSmtChars + projectedChars > MAX_TOTAL_SPLIT_SMT_CHARS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `total wasm split SMT-LIB2 output exceeds cap of ${String(MAX_TOTAL_SPLIT_SMT_CHARS)}`,
        };
      }
      const prefix = lines.slice(0, prefixLineCount);
      const parts = clauses.map((cl) => [...prefix, "(assert (not " + cl + "))", "(check-sat)"]);
      totalSplitSmtChars += projectedChars;
      return { ok: true, qfParts: parts, exactConjunctSplit: true };
    }
    if (goal.indexOf("(forall ") < 0 && goal.indexOf("(exists ") < 0) {
      const clauses = splitSmtTopAndClauses(goal);
      if (clauses.length <= 1) return { ok: true, qfParts: undefined, exactConjunctSplit: false };
      const nonMem: string[] = [];
      const memClauses: string[] = [];
      for (let ci = 0; ci < clauses.length; ci++) {
        const cl = clauses[ci] as string;
        if (cl.indexOf("(select ") >= 0) memClauses.push(cl);
        else nonMem.push(cl);
      }
      if (memClauses.length < 4) return { ok: true, qfParts: undefined, exactConjunctSplit: false };
      const partCount = memClauses.length + (nonMem.length > 0 ? 1 : 0);
      if (partCount > MAX_SPLIT_PARTS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `wasm VC '${vcName}' split part count (${String(partCount)}) exceeds cap of ${String(MAX_SPLIT_PARTS)}`,
        };
      }
      const prefixLineCount = Math.max(0, lines.length - 2);
      const projectedLines = partCount * (prefixLineCount + 2);
      if (projectedLines > MAX_SPLIT_TOTAL_LINES) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `wasm VC '${vcName}' split query lines (${String(projectedLines)}) exceed cap of ${String(MAX_SPLIT_TOTAL_LINES)}`,
        };
      }
      let prefixChars = 0;
      for (let i = 0; i < prefixLineCount; i++) prefixChars += (lines[i] as string).length + 1;
      let clausesChars = 0;
      for (let i = 0; i < clauses.length; i++) clausesChars += (clauses[i] as string).length + 28;
      const projectedChars = partCount * prefixChars + clausesChars;
      if (projectedChars > MAX_SPLIT_TOTAL_CHARS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `wasm VC '${vcName}' split query size (${String(projectedChars)}) exceeds cap of ${String(MAX_SPLIT_TOTAL_CHARS)}`,
        };
      }
      if (totalSplitSmtChars + projectedChars > MAX_TOTAL_SPLIT_SMT_CHARS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `total wasm split SMT-LIB2 output exceeds cap of ${String(MAX_TOTAL_SPLIT_SMT_CHARS)}`,
        };
      }
      const prefix = lines.slice(0, prefixLineCount);
      const parts: string[][] = [];
      let actualChars = 0;
      if (nonMem.length > 0) {
        const nmGoal = nonMem.length === 1 ? (nonMem[0] as string) : "(and " + nonMem.join(" ") + ")";
        const pLines = [...prefix, "(assert (not " + nmGoal + "))", "(check-sat)"];
        for (let k = 0; k < pLines.length; k++) actualChars += (pLines[k] as string).length + 1;
        parts.push(pLines);
      }
      for (let mi = 0; mi < memClauses.length; mi++) {
        const cl = memClauses[mi] as string;
        let maxLetRef = -1;
        const lm = cl.matchAll(/\blet_(\d+)\b/g);
        for (const m of lm) {
          const n = Number(m[1]);
          if (n > maxLetRef) maxLetRef = n;
        }
        const partPrefix = prefix.filter((ln) => {
          if (!ln.startsWith("(assert (= let_") || ln.indexOf("(bvmul ") < 0) return true;
          const km = ln.match(/^\(assert \(= let_(\d+) /);
          return km === null || Number(km[1]) <= maxLetRef;
        });
        const pLines = [...partPrefix, "(assert (not " + cl + "))", "(check-sat)"];
        for (let k = 0; k < pLines.length; k++) actualChars += (pLines[k] as string).length + 1;
        if (actualChars > MAX_SPLIT_TOTAL_CHARS || totalSplitSmtChars + actualChars > MAX_TOTAL_SPLIT_SMT_CHARS) {
          return {
            ok: false,
            code: "prove-vc-budget",
            message: `wasm VC '${vcName}' split query size exceeds budget cap`,
          };
        }
        parts.push(pLines);
      }
      totalSplitSmtChars += actualChars;
      return { ok: true, qfParts: parts, exactConjunctSplit: false };
    }
    return { ok: true, qfParts: undefined, exactConjunctSplit: false };
  }
  function pushVc(name: string, kind: SmtVcKind, lines: string[], qfParts?: string[][], exactConjunctSplit?: boolean): { ok: true } | { ok: false; code: string; message: string } {
    const vc = makeVc(name, kind, lines, qfParts, exactConjunctSplit);
    if (vc.smt2.length > MAX_VC_CHARS) {
      return { ok: false, code: "prove-vc-budget", message: `wasm VC '${name}' size (${String(vc.smt2.length)}) exceeds cap of ${String(MAX_VC_CHARS)}` };
    }
    totalSmtChars += vc.smt2.length;
    if (totalSmtChars > MAX_TOTAL_SMT_CHARS) {
      return { ok: false, code: "prove-vc-budget", message: `total wasm SMT-LIB2 output exceeds cap of ${String(MAX_TOTAL_SMT_CHARS)}` };
    }
    vcs.push(vc);
    return { ok: true };
  }

  // Promote any FP NaN declarations/constraints created while lowering spec `lets` and `requires`
  // directly into `baseHeader` / `preAsserts` so every VC (non-vacuity, pre-obligations, entry, AND cutpoint) inherits them.
  const preHasFpNanApprox = entryState.extraDecls.length > 0;
  for (let i = 0; i < entryState.extraDecls.length; i++) baseHeader.push(entryState.extraDecls[i] as string);
  for (let i = 0; i < entryState.extraAsserts.length; i++) preAsserts.push(entryState.extraAsserts[i] as string);
  entryState.extraDecls.length = 0;
  entryState.extraAsserts.length = 0;

  // VC 0: Non-vacuity check (MUST be `sat`)
  const nvLines: string[] = [...baseHeader];
  for (let i = 0; i < preAsserts.length; i++) nvLines.push("(assert " + (preAsserts[i] as string) + ")");
  if (conditionalMode && relyGuarantee !== null && relyGuarantee.relations.length > 0) {
    const relNv = buildRgRelationsNonVacuityChecks(relyGuarantee, rgResolvedEnv);
    if (!relNv.ok) {
      return { ok: false, code: "prove-rg-invalid", message: relNv.message };
    }
    for (let i = 0; i < relNv.decls.length; i++) nvLines.push(relNv.decls[i] as string);
    for (let i = 0; i < relNv.asserts.length; i++) nvLines.push("(assert " + (relNv.asserts[i] as string) + ")");
  }
  nvLines.push("(check-sat)");
  const nvPush = pushVc("vc_non_vacuity", "non_vacuity", nvLines);
  if (!nvPush.ok) return nvPush;

  // Dynamic ownership / rely-guarantee setup proof VC: proves alignment, non-wrapping linear-memory
  // bounds, atomic_only containment, pairwise disjointness, and dynamic bound non-vacuity for ALL
  // inputs satisfying `preAsserts`.
  if (conditionalMode && ownership !== null) {
    const dynSetup = buildRgDynamicSetupObligations(
      concurrencyModel === "rely-guarantee" ? relyGuarantee : null,
      ownership,
      rgResolvedEnv,
      entryParamExprs,
      memBytes,
      isMemory64,
    );
    if (!dynSetup.ok) {
      return { ok: false, code: "prove-rg-invalid", message: dynSetup.message };
    }
    if (dynSetup.obligations.length > 0) {
      const setupGoal =
        dynSetup.obligations.length === 1
          ? (dynSetup.obligations[0] as string)
          : "(and " + dynSetup.obligations.join(" ") + ")";
      const setupLines: string[] = [...baseHeader];
      for (let i = 0; i < preAsserts.length; i++) setupLines.push("(assert " + (preAsserts[i] as string) + ")");
      setupLines.push("(assert (not " + setupGoal + "))");
      setupLines.push("(check-sat)");
      const setupPush = pushVc("vc_rg_dynamic_setup", "proof", setupLines);
      if (!setupPush.ok) return setupPush;
    }
  }

  // Security Review Findings 1, 3 & 5: prove every udiv/urem divisor, load offset/span, and frame_outside
  // appearing in spec.lets / spec.requires is defined under ONLY the prior premises (never assuming itself).
  if (preOblVcs.length > 0) {
    const preAssertPrefixChars: number[] = new Array<number>(preAsserts.length + 1);
    preAssertPrefixChars[0] = 0;
    for (let k = 0; k < preAsserts.length; k++) {
      preAssertPrefixChars[k + 1] = (preAssertPrefixChars[k] as number) + (preAsserts[k] as string).length + 10;
    }
    let totalPremiseOblChars = 0;
    for (let i = 0; i < preOblVcs.length; i++) {
      const po = preOblVcs[i]!;
      const limit = po.premiseCount !== null ? po.premiseCount : preAsserts.length;
      totalPremiseOblChars += (preAssertPrefixChars[limit] as number) + po.goal.length + 32;
      if (totalPremiseOblChars > MAX_PREMISE_OBL_WORK_CHARS) {
        return {
          ok: false,
          code: "prove-term-budget",
          message: `cumulative premise obligation budget (${String(MAX_PREMISE_OBL_WORK_CHARS)} chars) exceeded at VC '${po.name}'`,
        };
      }
      const pLines: string[] = [...baseHeader];
      const includeFolds = po.includeFoldNames;
      for (let j = 0; j < limit; j++) {
        if (includeFolds !== undefined && includeFolds !== "all") {
          const fname = foldAxiomAssertNameByIndex.get(j);
          if (fname !== undefined && !includeFolds.has(fname)) continue;
        }
        pLines.push("(assert " + (preAsserts[j] as string) + ")");
      }
      pLines.push("(assert (not " + po.goal + "))");
      pLines.push("(check-sat)");
      const pPush = pushVc(po.name, "proof", pLines);
      if (!pPush.ok) return pPush;
    }
  }

  type LoweredVcTerm = { expr: string; decls: string[]; asserts: string[] };

  function lowerPost(
    st: WasmSymState,
    vcBudget: { remaining: number },
    spanStartId: number = ctxBase.nextSpanId.n,
    spanIdPrefix?: string,
  ): LoweredVcTerm | null {
    if (st.loc.kind === "trapped") return { expr: "false", decls: [], asserts: [] };
    const divObls: string[] = [];
    const vcDecls: string[] = [];
    const vcAsserts: string[] = [];
    const postFoldNames = wasmPostFolds.length > 0 ? new Map<string, string>(ctxBase.foldFnNames) : ctxBase.foldFnNames;
    const ctx: WasmLowerCtx = {
      ...ctxBase,
      curState: st,
      foldFnNames: postFoldNames,
      vars: new Map<string, string>(),
      quantAddrs: new Map<string, string>(),
      activeQuants: [],
      guardConds: [],
      divNonZeroObligations: divObls,
      termBudget: vcBudget,
      spanDecls: vcDecls,
      spanAsserts: vcAsserts,
      spanTermCache: new Map<string, string>(ctxBase.spanTermCache),
      nextSpanId: { n: spanStartId },
      spanIdPrefix,
    };
    for (let pf = 0; pf < wasmPostFolds.length; pf++) {
      const entryPf = wasmPostFolds[pf]!;
      const f = entryPf.fold;
      const fnName = (spanIdPrefix ?? "") + "wfold_post_" + String(entryPf.index);
      postFoldNames.set(f.name, fnName);
      vcDecls.push("(declare-fun " + fnName + " ((_ BitVec 64)) " + smtSortOf(f.sort) + ")");
      const initTerm = lowerWasmExpr(f.init, ctx);
      if (initTerm === null) return null;
      vcAsserts.push("(= (" + fnName + " " + bv64Int(0) + ") " + initTerm + ")");
      const elemWidth = foldElemWidth(f.elem);
      const stepIdx = "wpfn_" + String(entryPf.index);
      const stepOff64 = elemWidth === 1 ? stepIdx : "(bvmul " + stepIdx + " " + bv64Int(elemWidth) + ")";
      const stepOffAddr = isMemory64 ? stepOff64 : "((_ extract 31 0) " + stepOff64 + ")";
      const memCheck1 = emitWasmFoldMemCheck(entryPf.ptrParam, entryPf.baseTerm, entryPf.cntTerm, elemWidth, ctx);
      if (memCheck1 === null) return null;
      divObls.push(memCheck1);
      if (entryPf.base2Term !== null) {
        const memCheck2 = emitWasmFoldMemCheck(entryPf.ptr2Param, entryPf.base2Term, entryPf.cntTerm, elemWidth, ctx);
        if (memCheck2 === null) return null;
        divObls.push(memCheck2);
      }
      ctx.accTerm = "(" + fnName + " " + stepIdx + ")";
      ctx.elemTerm = loadMemPostAware(st.mem, "(bvadd " + entryPf.baseTerm + " " + stepOffAddr + ")", elemWidth, isMemory64, ctx.conditionalPostHavoc);
      ctx.elem2Term =
        entryPf.base2Term !== null
          ? loadMemPostAware(st.mem, "(bvadd " + entryPf.base2Term + " " + stepOffAddr + ")", elemWidth, isMemory64, ctx.conditionalPostHavoc)
          : null;
      ctx.idxTerm = stepIdx;
      ctx.accSort = f.sort;
      ctx.elemSort = foldElemSort(f.elem);
      ctx.activeQuants.push({ smtVar: stepIdx, smtSort: "(_ BitVec 64)", inRange: "(bvult " + stepIdx + " " + entryPf.cntTerm + ")" });
      const stepTerm = lowerWasmExpr(f.step, ctx);
      ctx.activeQuants.pop();
      ctx.accTerm = null;
      ctx.elemTerm = null;
      ctx.elem2Term = null;
      ctx.idxTerm = null;
      ctx.accSort = null;
      ctx.elemSort = null;
      if (stepTerm === null) return null;
      vcAsserts.push(
        "(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + entryPf.cntTerm + ") (= (" + fnName + " (bvadd " + stepIdx + " " + bv64Int(1) + ")) " + stepTerm + ")))",
      );
    }
    const clauses: string[] = [];
    for (let i = 0; i < st.trapChecks.length; i++) clauses.push(st.trapChecks[i] as string);
    const postStride =
      hints !== null && hints.forallStride !== undefined && hints.forallStride !== null
        ? hints.forallStride
        : null;
    if (!eraseOnly) {
      for (let i = 0; i < spec.ensures.length; i++) {
        const rawEnsure = spec.ensures[i] as SpecExpr;
        const ensure = postStride === null ? rawEnsure : unrollForallGoalsWasm(rawEnsure, postStride);
        const c = lowerWasmExpr(ensure, ctx);
        if (c === null) return null;
        clauses.push(c);
      }
    }
    if (spec.secrets !== undefined && spec.secrets !== null && spec.secrets.erase.memory.length > 0) {
      for (let i = 0; i < spec.secrets.erase.memory.length; i++) {
        const em = spec.secrets.erase.memory[i] as (typeof spec.secrets.erase.memory)[number];
        const varName = "erase_i_" + String(i);
        const loExpr = wasmByteSpanRefToU64Expr(em.offBytes, spec.params);
        const lenExpr = wasmByteSpanRefToU64Expr(em.lenBytes, spec.params);
        const hiExpr: SpecExpr = { op: "bin", binOp: "add", a: loExpr, b: lenExpr };
        const eraseQuant: SpecExpr = {
          op: "quant",
          quant: "forall",
          varName,
          lo: loExpr,
          hi: hiExpr,
          body: {
            op: "cmp",
            cmpOp: "eq",
            a: { op: "load", width: 1, mem: "post", ptr: em.ptr, off: { op: "var", name: varName } },
            b: { op: "lit", sort: "u8", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false },
          },
        };
        const c = lowerWasmExpr(eraseQuant, ctx);
        if (c === null) return null;
        clauses.push(c);
      }
    }
    for (let i = 0; i < divObls.length; i++) clauses.push(divObls[i] as string);
    const expr = clauses.length === 0 ? "true" : clauses.length === 1 ? (clauses[0] as string) : "(and " + clauses.join(" ") + ")";
    return { expr, decls: vcDecls, asserts: vcAsserts };
  }

  function lowerInv(
    inv: HintInvariant,
    st: WasmSymState,
    vcBudget: { remaining: number },
    vcDecls: string[],
    vcAsserts: string[],
    vcCache: Map<string, string>,
    vcSpanId: { n: number },
    unrollGoals: boolean = false,
  ): string | null {
    const divObls: string[] = [];
    const ctx: WasmLowerCtx = {
      ...ctxBase,
      curState: st,
      vars: new Map<string, string>(),
      quantAddrs: new Map<string, string>(),
      activeQuants: [],
      guardConds: [],
      divNonZeroObligations: divObls,
      termBudget: vcBudget,
      spanDecls: vcDecls,
      spanAsserts: vcAsserts,
      spanTermCache: vcCache,
      nextSpanId: vcSpanId,
    };
    const invStride =
      inv.unroll !== undefined && inv.unroll !== null
        ? inv.unroll
        : hints !== null && hints.forallStride !== undefined && hints.forallStride !== null
          ? hints.forallStride
          : null;
    const exprToLower = unrollGoals && invStride !== null ? unrollForallGoalsWasm(inv.expr, invStride) : inv.expr;
    const e = lowerWasmExpr(exprToLower, ctx);
    if (e === null) return null;
    if (divObls.length === 0) return e;
    return "(and " + e + " " + divObls.join(" ") + ")";
  }

  function lowerRank(
    inv: HintInvariant,
    st: WasmSymState,
    vcBudget: { remaining: number },
    vcDecls: string[],
    vcAsserts: string[],
    vcCache: Map<string, string>,
    vcSpanId: { n: number },
  ): string | null {
    if (inv.ranking === null) return null;
    const divObls: string[] = [];
    const ctx: WasmLowerCtx = {
      ...ctxBase,
      curState: st,
      vars: new Map<string, string>(),
      quantAddrs: new Map<string, string>(),
      activeQuants: [],
      guardConds: [],
      divNonZeroObligations: divObls,
      termBudget: vcBudget,
      spanDecls: vcDecls,
      spanAsserts: vcAsserts,
      spanTermCache: vcCache,
      nextSpanId: vcSpanId,
    };
    const e = lowerWasmExpr(inv.ranking, ctx);
    if (e === null || divObls.length > 0) return null;
    return e;
  }

  const wasmCalleeMap = new Map<number, WasmCalleeSummaryHint>();
  if (hints !== null && hints.wasmCalleeSummaries !== undefined) {
    for (let i = 0; i < hints.wasmCalleeSummaries.length; i++) {
      const cs = hints.wasmCalleeSummaries[i] as WasmCalleeSummaryHint;
      wasmCalleeMap.set(cs.funcIndex, cs);
    }
  }
  if (selfRecursiveSummary !== null && !wasmCalleeMap.has(resolved.funcIndex)) {
    wasmCalleeMap.set(resolved.funcIndex, selfRecursiveSummary);
  }
  const activeWasmCallees = wasmCalleeMap.size > 0 ? wasmCalleeMap : null;

  // Entry VCs: pc 0 -> {cutpoints, return/trap}
  const entryRun = runWasmAcyclic(
    body.insns,
    cfg,
    entryState,
    stopIndices,
    memBytes,
    funcType.results.length,
    mod.types,
    "we",
    isMemory64,
    allowThreads,
    interferenceHavoc,
    blockingContext,
    mem0IsShared,
    fpModel,
    conditionalMode,
    relyGuarantee,
    activeWasmCallees,
    modGlobals,
    rgResolvedEnv,
  );
  if (!entryRun.ok) return entryRun;

  // Track constant/invariant v128 locals that reach a cutpoint identically on all incoming paths
  // (entry AND cutpoint edges) as closed entry-scope expressions (no path-local `we_t*` / `wl_*`
  // temps) and are never mutated inside the enclosing loop body.
  const resolveClosedV128 = (ex: WasmSymState, v: StackVal): StackVal | null => {
    if (v.type !== "v128") return null;
    const rev = new Map<string, string>();
    for (const [k, sym] of ex.termCache.entries()) {
      const colon = k.indexOf(":");
      if (colon >= 0) rev.set(sym, k.slice(colon + 1));
    }
    const expandTerm = (term: string, depth: number): string | null => {
      if (depth > 8) return null;
      if (term.indexOf("wl_") >= 0) return null;
      let cur = term;
      if (rev.has(cur)) {
        cur = rev.get(cur) as string;
      }
      if (cur.indexOf("we_t") >= 0 || cur.indexOf("wl_") >= 0) {
        // Expand embedded path-local temp tokens safely; fail closed if any remain unresolved.
        let out = "";
        let pos = 0;
        while (pos < cur.length) {
          const idx = cur.indexOf("we_t", pos);
          if (idx < 0) {
            out += cur.slice(pos);
            break;
          }
          out += cur.slice(pos, idx);
          let end = idx + 4;
          while (end < cur.length) {
            const ch = cur.charCodeAt(end);
            if (ch >= 48 && ch <= 57) end += 1;
            else break;
          }
          const tok = cur.slice(idx, end);
          const def = rev.get(tok);
          if (def === undefined) return null;
          const expanded = expandTerm(def, depth + 1);
          if (expanded === null) return null;
          out += expanded;
          pos = end;
        }
        cur = out;
      }
      if (cur.indexOf("we_") >= 0 || cur.indexOf("wl_") >= 0) return null;
      if (cur.length > 512) return null;
      return cur;
    };
    if (v.lanes !== undefined) {
      const lanes: string[] = [];
      for (let k = 0; k < v.lanes.length; k++) {
        const exp = expandTerm(v.lanes[k] as string, 0);
        if (exp === null) return null;
        lanes.push(exp);
      }
      return makeV128FromLanes(lanes);
    }
    if (v.expr !== "") {
      const exp = expandTerm(v.expr, 0);
      if (exp === null) return null;
      return { type: "v128", expr: exp };
    }
    return null;
  };

  const v128Key = (v: StackVal): string => (v.lanes !== undefined ? v.lanes.join(",") : v.expr);

  const entryV128AtCut = new Map<number, Map<number, StackVal>>();
  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as WasmSymState;
    if (ex.loc.kind !== "at") continue;
    const cutOff = ex.loc.idx;
    let perLoc = entryV128AtCut.get(cutOff);
    if (perLoc === undefined) {
      perLoc = new Map<number, StackVal>();
      for (let l = 0; l < ex.locals.length; l++) {
        const lv = ex.locals[l] as StackVal;
        if (lv.type === "v128") {
          const closed = resolveClosedV128(ex, lv);
          if (closed !== null) perLoc.set(l, closed);
        }
      }
      entryV128AtCut.set(cutOff, perLoc);
    } else {
      for (const [l, prevVal] of perLoc.entries()) {
        const closedCur = resolveClosedV128(ex, ex.locals[l] as StackVal);
        if (closedCur === null || v128Key(prevVal) !== v128Key(closedCur)) perLoc.delete(l);
      }
    }
  }
  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as WasmSymState;
    const vcBudget = { remaining: MAX_TERM_CHARS };
    let goal: string | null = null;
    let vcDecls: string[] = [];
    let vcAsserts: string[] = [];
    let tag = ex.loc.kind === "trapped" ? "trap" : "ret";
    if (ex.loc.kind === "returned" || ex.loc.kind === "trapped") {
      const lowered = lowerPost(ex, vcBudget);
      if (lowered !== null) {
        goal = lowered.expr;
        vcDecls = lowered.decls;
        vcAsserts = lowered.asserts;
      }
    } else {
      const dstIdx = ex.loc.idx;
      const inv = invByIdx.get(dstIdx);
      if (inv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at insn ${String(dstIdx)}` };
      const invTerm = lowerInv(inv, ex, vcBudget, vcDecls, vcAsserts, new Map<string, string>(ctxBase.spanTermCache), { n: ctxBase.nextSpanId.n }, true);
      if (invTerm === null) {
        return vcBudget.remaining < 0
          ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering invariant at insn ${String(dstIdx)}` }
          : { ok: false, code: "prove-lower-error", message: `cannot lower invariant at insn ${String(dstIdx)}` };
      }
      const parts = ex.trapChecks.concat([invTerm]);
      goal = parts.length === 1 ? (parts[0] as string) : "(and " + parts.join(" ") + ")";
      tag = "inv_" + String(dstIdx);
    }
    if (goal === null) {
      return vcBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering entry_${String(i)}_${tag}` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower entry_${String(i)}_${tag}` };
    }
    // Finding 5: emit dedicated pre-call precondition VCs strictly before post-call exit VCs
    if (ex.callPrecondChecks !== undefined) {
      for (let cpi = 0; cpi < ex.callPrecondChecks.length; cpi++) {
        const cp = ex.callPrecondChecks[cpi] as WasmCallPrecondCheck;
        const cpGoal = cp.reqs.length === 1 ? (cp.reqs[0] as string) : "(and " + cp.reqs.join(" ") + ")";
        const cpLines: string[] = [...baseHeader, ...cp.decls];
        for (let k = 0; k < preAsserts.length; k++) cpLines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < cp.asserts.length; k++) cpLines.push("(assert " + (cp.asserts[k] as string) + ")");
        for (let k = 0; k < cp.path.length; k++) cpLines.push("(assert " + (cp.path[k] as string) + ")");
        cpLines.push("(assert (not " + cpGoal + "))");
        cpLines.push("(check-sat)");
        const cpPushed = pushVc("vc_entry_" + String(i) + "_" + cp.tag + "_precond", "proof", cpLines);
        if (!cpPushed.ok) return cpPushed;
      }
    }
    // Discharge every rely-guarantee write obligation on its own prefix strictly before any downstream
    // rely assumptions or write observations so a later contradictory rely cannot vacate an earlier failure.
    if (ex.rgGuaranteeChecks !== undefined) {
      for (let rgi = 0; rgi < ex.rgGuaranteeChecks.length; rgi++) {
        const rgc = ex.rgGuaranteeChecks[rgi] as WasmCallPrecondCheck;
        const rgGoal = rgc.reqs.length === 1 ? (rgc.reqs[0] as string) : "(and " + rgc.reqs.join(" ") + ")";
        const rgLines: string[] = [...baseHeader, ...rgc.decls];
        for (let k = 0; k < preAsserts.length; k++) rgLines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < rgc.asserts.length; k++) rgLines.push("(assert " + (rgc.asserts[k] as string) + ")");
        for (let k = 0; k < rgc.path.length; k++) rgLines.push("(assert " + (rgc.path[k] as string) + ")");
        rgLines.push("(assert (not " + rgGoal + "))");
        rgLines.push("(check-sat)");
        const rgPushed = pushVc("vc_entry_" + String(i) + "_" + rgc.tag + "_guar", "proof", rgLines);
        if (!rgPushed.ok) return rgPushed;
      }
    }
    const lines: string[] = [...baseHeader, ...ex.extraDecls, ...vcDecls];
    for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
    for (let k = 0; k < ex.extraAsserts.length; k++) lines.push("(assert " + (ex.extraAsserts[k] as string) + ")");
    for (let k = 0; k < vcAsserts.length; k++) lines.push("(assert " + (vcAsserts[k] as string) + ")");
    for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
    lines.push("(assert (not " + goal + "))");
    lines.push("(check-sat)");
    const vcName = "vc_entry_" + String(i) + "_" + tag;
    const splitRes = buildBoundedGoalSplit(vcName, lines, goal);
    if (!splitRes.ok) return splitRes;
    const pushed = pushVc(vcName, "proof", lines, splitRes.qfParts, splitRes.exactConjunctSplit);
    if (!pushed.ok) return pushed;
  }

  // Loop / cutpoint VCs: symbolically execute every cutpoint, compute iterative Tarjan SCCs,
  // and require strict unsigned ranking decrease on EVERY cyclic edge (self-loops and multi-cutpoint SCCs).
  const cfgNonNull = cfg;
  const funcResultCount = funcType.results.length;
  function framesAtIndex(targetIdx: number): { ok: true; frames: CtrlFrame[] } | { ok: false; code: string; message: string } {
    const fstack: CtrlFrame[] = [{ kind: "func", startIdx: -1, elseIdx: -1, endIdx: funcEndIdx, stackHeight: 0, arity: funcResultCount }];
    for (let j = 0; j < targetIdx; j++) {
      const m = (body.insns[j] as WasmInsn).mnemonic;
      if (m === "block" || m === "loop" || m === "if") {
        const endIdx = cfgNonNull.endOf.get(j) as number;
        if (endIdx >= targetIdx) {
          const elseIdx = cfgNonNull.elseOf.get(j) ?? -1;
          const ar = resolveBlockArity(body.insns[j] as WasmInsn, mod.types);
          if (!ar.ok) return ar;
          fstack.push({ kind: m, startIdx: j, elseIdx, endIdx, stackHeight: 0, arity: ar.arity });
        }
      }
    }
    return { ok: true, frames: fstack };
  }

  type WasmCutRun = {
    cutIdx: number;
    inv: HintInvariant;
    lpDecls: string[];
    lpAsserts: string[];
    preInv: string;
    preRank: string | null;
    roV128Asserts: string[];
    exits: WasmSymState[];
    mergedBranchWitnesses: WasmMergedBranchWitness[];
  };
  const cutRuns: WasmCutRun[] = [];
  const cutNodes: number[] = [];
  const adj = new Map<number, Set<number>>();

  // Precompute enclosing-loop frames and written locals per cutpoint, then initialize preserved
  // v128 locals from entry paths and drop any local that disagrees on ANY incoming cutpoint edge
  // (monotone fixpoint until every preserved v128 local agrees across entry AND all cutpoint edges).
  const cutFramesMap = new Map<number, CtrlFrame[]>();
  const preservedV128 = new Map<number, Map<number, StackVal>>();
  for (const [cutIdx] of invByIdx.entries()) {
    const cutFramesRes = framesAtIndex(cutIdx);
    if (!cutFramesRes.ok) return cutFramesRes;
    const cutFrames = cutFramesRes.frames;
    cutFramesMap.set(cutIdx, cutFrames);
    let outerLoopStart = -1;
    let outerLoopEnd = -1;
    for (let f = 0; f < cutFrames.length; f++) {
      const fr = cutFrames[f] as CtrlFrame;
      if (fr.kind === "loop") {
        outerLoopStart = fr.startIdx;
        outerLoopEnd = fr.endIdx;
        break;
      }
    }
    const writtenInLoop = new Set<number>();
    const scanLo = outerLoopStart >= 0 ? outerLoopStart : 0;
    const scanHi = outerLoopStart >= 0 ? outerLoopEnd : body.insns.length - 1;
    for (let j = scanLo; j <= scanHi && j < body.insns.length; j++) {
      const ji = body.insns[j] as WasmInsn;
      if ((ji.mnemonic === "local.set" || ji.mnemonic === "local.tee") && ji.imm.kind === "u32") {
        writtenInLoop.add(ji.imm.value);
      }
    }
    const entryInvs = outerLoopStart >= 0 ? entryV128AtCut.get(cutIdx) : undefined;
    const kept = new Map<number, StackVal>();
    if (entryInvs !== undefined) {
      for (const [locIdx, val] of entryInvs.entries()) {
        if (!writtenInLoop.has(locIdx)) kept.set(locIdx, val);
      }
    }
    preservedV128.set(cutIdx, kept);
  }

  const maxV128Passes = invByIdx.size * localTypes.length + 2;
  for (let pass = 0; pass < maxV128Passes; pass++) {
    cutRuns.length = 0;
    cutNodes.length = 0;
    adj.clear();
    for (const [cutIdx, inv] of invByIdx.entries()) {
      const pfx = "wl_" + String(cutIdx);
      const lpDecls: string[] = [];
      const lpLocals: StackVal[] = [];
      const cutFrames = cutFramesMap.get(cutIdx) as CtrlFrame[];
      const v128Invs = preservedV128.get(cutIdx);
      const roV128Asserts: string[] = [];
      for (let i = 0; i < localTypes.length; i++) {
        const t = localTypes[i] as WasmSymType;
        const sym = pfx + "_local" + String(i);
        if (t === "v128" && v128Invs !== undefined) {
          const invVal = v128Invs.get(i);
          if (invVal !== undefined) {
            lpLocals.push(invVal);
            continue;
          }
        }
        lpDecls.push("(declare-const " + sym + " " + smtSortOfWasm(t) + ")");
        lpLocals.push({ type: t, expr: sym });
      }
      const lpMem = pfx + "_mem";
      lpDecls.push("(declare-const " + lpMem + " " + memSort + ")");
      const lpGlobals = entryGlobals !== undefined ? new Map<number, StackVal>(entryGlobals) : undefined;
      if (lpGlobals !== undefined && bodyHasCall) {
        for (let gi = 0; gi < symGlobalIndices.length; gi++) {
          const gIdx = symGlobalIndices[gi] as number;
          const ge = modGlobals[gIdx] as WasmGlobalEntry;
          if (ge.mutable && ge.symType !== null) {
            const gSym = pfx + "_global_" + String(gIdx);
            lpDecls.push("(declare-const " + gSym + " " + smtSortOfWasm(ge.symType) + ")");
            lpGlobals.set(gIdx, { type: ge.symType, expr: gSym });
          }
        }
      }
      const cutBudget = { remaining: MAX_TERM_CHARS };
      const lpState: WasmSymState = {
        loc: { kind: "at", idx: cutIdx },
        locals: lpLocals,
        ...(lpGlobals !== undefined ? { globals: lpGlobals } : {}),
        stack: [],
        frames: cutFrames,
        mem: lpMem,
        path: [],
        extraDecls: [],
        extraAsserts: [],
        trapChecks: [],
        visitedInsns: [],
        takenArms: [],
        armPrefixes: [],
        selectArms: [],
        approxArms: [],
        branchTrace: [],
        selectConds: [],
        relaxedChoices: [],
        sharedNanSyms: [],
        initialMemLoads: [],
        overApproximated: false,
        exactSnapshot: null,
        returned: null,
        nextFillId: 0,
        termBudget: cutBudget,
        termCache: new Map<string, string>(),
      };
      const lpAsserts: string[] = [];
      const lpSpanCache = new Map<string, string>(ctxBase.spanTermCache);
      const lpSpanId = { n: ctxBase.nextSpanId.n };
      const preInv = lowerInv(inv, lpState, cutBudget, lpDecls, lpAsserts, lpSpanCache, lpSpanId);
      if (preInv === null) {
        return cutBudget.remaining < 0
          ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded at cutpoint ${String(cutIdx)}` }
          : { ok: false, code: "prove-lower-error", message: `cannot lower invariant at insn ${String(cutIdx)}` };
      }
      const preRank = lowerRank(inv, lpState, cutBudget, lpDecls, lpAsserts, lpSpanCache, lpSpanId);

      // Promote any FP NaN declarations/constraints created while lowering cutpoint
      // invariant / ranking expressions directly into `lpDecls` / `lpAsserts` so
      // `preInv` / `preRank` never depend on path-local `ex.extraDecls` symbols.
      for (let ei = 0; ei < lpState.extraDecls.length; ei++) lpDecls.push(lpState.extraDecls[ei] as string);
      for (let ei = 0; ei < lpState.extraAsserts.length; ei++) lpAsserts.push(lpState.extraAsserts[ei] as string);
      lpState.extraDecls.length = 0;
      lpState.extraAsserts.length = 0;
      lpState.termBudget = { remaining: MAX_EXEC_TERM_CHARS };

      const lpRun = runWasmAcyclic(
        body.insns,
        cfg,
        lpState,
        stopIndices,
        memBytes,
        funcType.results.length,
        mod.types,
        pfx,
        isMemory64,
        allowThreads,
        interferenceHavoc,
        blockingContext,
        mem0IsShared,
        fpModel,
        conditionalMode,
        relyGuarantee,
        activeWasmCallees,
        modGlobals,
        rgResolvedEnv,
      );
      if (!lpRun.ok) return lpRun;
      const targets = new Set<number>();
      for (let i = 0; i < lpRun.exits.length; i++) {
        const ex = lpRun.exits[i] as WasmSymState;
        if (ex.loc.kind === "at") targets.add(ex.loc.idx);
      }
      cutNodes.push(cutIdx);
      adj.set(cutIdx, targets);
      cutRuns.push({
        cutIdx,
        inv,
        lpDecls,
        lpAsserts,
        preInv,
        preRank,
        roV128Asserts,
        exits: lpRun.exits,
        mergedBranchWitnesses: lpRun.mergedBranchWitnesses,
      });
    }

    // Verify every preserved v128 local at every destination cutpoint agrees on ALL incoming
    // cutpoint edges; drop (havoc) any local that disagrees and re-run until fixed point.
    let v128Changed = false;
    for (let h = 0; h < cutRuns.length; h++) {
      const cr = cutRuns[h] as WasmCutRun;
      for (let i = 0; i < cr.exits.length; i++) {
        const ex = cr.exits[i] as WasmSymState;
        if (ex.loc.kind !== "at") continue;
        const dstMap = preservedV128.get(ex.loc.idx);
        if (dstMap === undefined || dstMap.size === 0) continue;
        for (const [locIdx, expectedVal] of dstMap.entries()) {
          const closedIncoming = resolveClosedV128(ex, ex.locals[locIdx] as StackVal);
          if (closedIncoming === null || v128Key(closedIncoming) !== v128Key(expectedVal)) {
            dstMap.delete(locIdx);
            v128Changed = true;
          }
        }
      }
    }
    if (!v128Changed) break;
  }

  const sccOf = computeCutpointSccs(cutNodes, adj);

  for (let h = 0; h < cutRuns.length; h++) {
    const cr = cutRuns[h] as WasmCutRun;
    const cutIdx = cr.cutIdx;
    const srcScc = sccOf.get(cutIdx);
    for (let i = 0; i < cr.exits.length; i++) {
      const ex = cr.exits[i] as WasmSymState;
      const vcBudget = { remaining: MAX_TERM_CHARS };
      let goal: string | null = null;
      let vcDecls: string[] = [];
      let vcAsserts: string[] = [];
      const vcSpanCache = new Map<string, string>(ctxBase.spanTermCache);
      const vcSpanId = { n: ctxBase.nextSpanId.n + 100_000 };
      let tag = ex.loc.kind === "trapped" ? "trap" : "ret";
      if (ex.loc.kind === "returned" || ex.loc.kind === "trapped") {
        const lowered = lowerPost(ex, vcBudget, vcSpanId.n, "post_");
        if (lowered !== null) {
          goal = lowered.expr;
          vcDecls = lowered.decls;
          vcAsserts = lowered.asserts;
        }
      } else {
        const dstIdx = ex.loc.idx;
        const dstInv = invByIdx.get(dstIdx);
        if (dstInv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at insn ${String(dstIdx)}` };
        const postInv = lowerInv(dstInv, ex, vcBudget, vcDecls, vcAsserts, vcSpanCache, vcSpanId, true);
        if (postInv === null) {
          return vcBudget.remaining < 0
            ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering invariant at insn ${String(dstIdx)}` }
            : { ok: false, code: "prove-lower-error", message: `cannot lower invariant at insn ${String(dstIdx)}` };
        }
        const parts = ex.trapChecks.concat([postInv]);
        const isCyclicEdge = dstIdx === cutIdx || (srcScc !== undefined && sccOf.get(dstIdx) === srcScc);
        if (isCyclicEdge) {
          const postRank = lowerRank(dstInv, ex, vcBudget, vcDecls, vcAsserts, vcSpanCache, vcSpanId);
          if (cr.preRank === null || postRank === null) {
            return vcBudget.remaining < 0
              ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering ranking at insn ${String(dstIdx)}` }
              : {
                  ok: false,
                  code: "prove-missing-ranking",
                  message: `cyclic wasm cutpoint edge ${String(cutIdx)} -> ${String(dstIdx)} requires termination ranking measures on both cutpoints`,
                };
          }
          parts.push("(bvult " + postRank + " " + cr.preRank + ")");
        }
        goal = parts.length === 1 ? (parts[0] as string) : "(and " + parts.join(" ") + ")";
        tag = "inv_" + String(dstIdx);
      }
      if (goal === null) {
        return vcBudget.remaining < 0
          ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering goal for wasm loop ${String(cutIdx)}` }
          : { ok: false, code: "prove-lower-error", message: `cannot lower goal for wasm loop ${String(cutIdx)}` };
      }
      if (ex.callPrecondChecks !== undefined) {
        for (let cpi = 0; cpi < ex.callPrecondChecks.length; cpi++) {
          const cp = ex.callPrecondChecks[cpi] as WasmCallPrecondCheck;
          const cpGoal = cp.reqs.length === 1 ? (cp.reqs[0] as string) : "(and " + cp.reqs.join(" ") + ")";
          const cpLines: string[] = [...baseHeader, ...cr.lpDecls, ...cp.decls];
          for (let k = 0; k < preAsserts.length; k++) cpLines.push("(assert " + (preAsserts[k] as string) + ")");
          for (let k = 0; k < cr.lpAsserts.length; k++) cpLines.push("(assert " + (cr.lpAsserts[k] as string) + ")");
          cpLines.push("(assert " + cr.preInv + ")");
          for (let k = 0; k < cr.roV128Asserts.length; k++) cpLines.push("(assert " + (cr.roV128Asserts[k] as string) + ")");
          for (let k = 0; k < cp.asserts.length; k++) cpLines.push("(assert " + (cp.asserts[k] as string) + ")");
          for (let k = 0; k < cp.path.length; k++) cpLines.push("(assert " + (cp.path[k] as string) + ")");
          cpLines.push("(assert (not " + cpGoal + "))");
          cpLines.push("(check-sat)");
          const cpPushed = pushVc("vc_loop_" + String(cutIdx) + "_" + String(i) + "_" + cp.tag + "_precond", "proof", cpLines);
          if (!cpPushed.ok) return cpPushed;
        }
      }
      if (ex.rgGuaranteeChecks !== undefined) {
        for (let rgi = 0; rgi < ex.rgGuaranteeChecks.length; rgi++) {
          const rgc = ex.rgGuaranteeChecks[rgi] as WasmCallPrecondCheck;
          const rgGoal = rgc.reqs.length === 1 ? (rgc.reqs[0] as string) : "(and " + rgc.reqs.join(" ") + ")";
          const rgLines: string[] = [...baseHeader, ...cr.lpDecls, ...rgc.decls];
          for (let k = 0; k < preAsserts.length; k++) rgLines.push("(assert " + (preAsserts[k] as string) + ")");
          for (let k = 0; k < cr.lpAsserts.length; k++) rgLines.push("(assert " + (cr.lpAsserts[k] as string) + ")");
          rgLines.push("(assert " + cr.preInv + ")");
          for (let k = 0; k < cr.roV128Asserts.length; k++) rgLines.push("(assert " + (cr.roV128Asserts[k] as string) + ")");
          for (let k = 0; k < rgc.asserts.length; k++) rgLines.push("(assert " + (rgc.asserts[k] as string) + ")");
          for (let k = 0; k < rgc.path.length; k++) rgLines.push("(assert " + (rgc.path[k] as string) + ")");
          rgLines.push("(assert (not " + rgGoal + "))");
          rgLines.push("(check-sat)");
          const rgPushed = pushVc("vc_loop_" + String(cutIdx) + "_" + String(i) + "_" + rgc.tag + "_guar", "proof", rgLines);
          if (!rgPushed.ok) return rgPushed;
        }
      }
      const lines: string[] = [...baseHeader, ...cr.lpDecls, ...ex.extraDecls, ...vcDecls];
      for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
      for (let k = 0; k < cr.lpAsserts.length; k++) lines.push("(assert " + (cr.lpAsserts[k] as string) + ")");
      lines.push("(assert " + cr.preInv + ")");
      for (let k = 0; k < cr.roV128Asserts.length; k++) lines.push("(assert " + (cr.roV128Asserts[k] as string) + ")");
      for (let k = 0; k < ex.extraAsserts.length; k++) lines.push("(assert " + (ex.extraAsserts[k] as string) + ")");
      for (let k = 0; k < vcAsserts.length; k++) lines.push("(assert " + (vcAsserts[k] as string) + ")");
      for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
      lines.push("(assert (not " + goal + "))");
      lines.push("(check-sat)");
      const vcName = "vc_loop_" + String(cutIdx) + "_" + String(i) + "_" + tag;
      const splitRes = buildBoundedGoalSplit(vcName, lines, goal);
      if (!splitRes.ok) return splitRes;
      const pushed = pushVc(vcName, "proof", lines, splitRes.qfParts, splitRes.exactConjunctSplit);
      if (!pushed.ok) return pushed;
    }
  }

  // Build sound entry-witness path coverage plan (disabled under over-approximating modes:
  // `interference-havoc`, `--fp-model opaque-bv`, and `--wasm-feature relaxed-simd`, where
  // fresh unconstrained choice symbols are sound for universal `unsat` obligations only).
  let pathCoveragePlan: EntryWitnessPlan | null = null;
  if (!interferenceHavoc && !conditionalMode && fpModel !== "opaque-bv" && !wasmFeatures.relaxedSimd && !preHasFpNanApprox) {
    const allBranchArms: ProofPathArm[] = [];
    for (let i = 0; i < body.insns.length; i++) {
      const pi = body.insns[i] as WasmInsn;
      if (pi.opcode === 0x04 || pi.opcode === 0x0d || pi.opcode === 0x1b || pi.opcode === 0x1c) {
        allBranchArms.push({ image_offset: pi.offset, arm: 0 });
        allBranchArms.push({ image_offset: pi.offset, arm: 1 });
      } else if (pi.opcode === 0x0e && pi.imm.kind === "br_table") {
        for (let t = 0; t <= pi.imm.targets.length; t++) {
          allBranchArms.push({ image_offset: pi.offset, arm: t });
        }
      }
    }
    let fixedWitnessChars = "(check-sat)\n".length;
    for (let k = 0; k < baseHeader.length; k++) fixedWitnessChars += (baseHeader[k] as string).length + 1;
    for (let k = 0; k < preAsserts.length; k++) fixedWitnessChars += (preAsserts[k] as string).length + 10;

    const buildWasmEntryWitnessQuery = (
      decls: readonly string[],
      asserts: readonly string[],
      path: readonly string[],
    ): { ok: true; smt2: string | null } | { ok: false; code: string; message: string } => {
      if (path.length === 0) return { ok: true, smt2: null };
      let queryChars = fixedWitnessChars;
      for (let k = 0; k < decls.length; k++) queryChars += (decls[k] as string).length + 1;
      for (let k = 0; k < asserts.length; k++) queryChars += (asserts[k] as string).length + 10;
      for (let k = 0; k < path.length; k++) queryChars += (path[k] as string).length + 10;
      if (queryChars > MAX_VC_CHARS) return { ok: true, smt2: null };
      if (totalSmtChars + queryChars > MAX_TOTAL_SMT_CHARS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `total wasm SMT-LIB2 output (including entry-witness coverage queries) exceeds cap of ${String(MAX_TOTAL_SMT_CHARS)}`,
        };
      }
      totalSmtChars += queryChars;
      const lines: string[] = [...baseHeader, ...decls];
      for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
      for (let k = 0; k < asserts.length; k++) lines.push("(assert " + (asserts[k] as string) + ")");
      for (let k = 0; k < path.length; k++) lines.push("(assert " + (path[k] as string) + ")");
      lines.push("(check-sat)");
      const smt2 = lines.join("\n") + "\n";
      return { ok: true, smt2 };
    };
    const mayReachViaCutpointOrApprox: ProofPathArm[] = [];
    for (let h = 0; h < cutRuns.length; h++) {
      const cr = cutRuns[h] as WasmCutRun;
      for (let ei = 0; ei < cr.exits.length; ei++) {
        const ex = cr.exits[ei] as WasmSymState;
        for (let ai = 0; ai < ex.takenArms.length; ai++) mayReachViaCutpointOrApprox.push(ex.takenArms[ai]!);
        for (let ai = 0; ai < ex.approxArms.length; ai++) mayReachViaCutpointOrApprox.push(ex.approxArms[ai]!);
        for (let si = 0; si < ex.selectArms.length; si++) {
          const sa = ex.selectArms[si]!;
          mayReachViaCutpointOrApprox.push({ image_offset: sa.image_offset, arm: sa.arm });
        }
      }
      for (let wi = 0; wi < cr.mergedBranchWitnesses.length; wi++) {
        const w = cr.mergedBranchWitnesses[wi] as WasmMergedBranchWitness;
        for (let ai = 0; ai < w.arms.length; ai++) mayReachViaCutpointOrApprox.push(w.arms[ai]!);
      }
    }
    const entryPaths: EntryWitnessPathRecord[] = [];
    const selectArmQueries: EntryWitnessArmQuery[] = [];
    const armPrefixQueries: EntryWitnessArmQuery[] = [];
    const seenSelectKeys = new Set<string>();
    const seenPrefixKeys = new Set<string>();
    for (let i = 0; i < entryRun.exits.length; i++) {
      const ex = entryRun.exits[i] as WasmSymState;
      for (let ai = 0; ai < ex.approxArms.length; ai++) {
        mayReachViaCutpointOrApprox.push(ex.approxArms[ai]!);
      }
      const snap = ex.exactSnapshot;
      const eDecls = snap !== null ? ex.extraDecls.slice(0, snap.declCount) : ex.extraDecls;
      const eAsserts = snap !== null ? ex.extraAsserts.slice(0, snap.assertCount) : ex.extraAsserts;
      const ePath = snap !== null ? ex.path.slice(0, snap.pathLen) : ex.path;
      const qRes = buildWasmEntryWitnessQuery(eDecls, eAsserts, ePath);
      if (!qRes.ok) return qRes;
      const smt2 = qRes.smt2;
      if (ePath.length > 0 && smt2 === null) {
        for (let ai = 0; ai < ex.takenArms.length; ai++) mayReachViaCutpointOrApprox.push(ex.takenArms[ai]!);
        for (let si = 0; si < ex.selectArms.length; si++) {
          const sa = ex.selectArms[si]!;
          mayReachViaCutpointOrApprox.push({ image_offset: sa.image_offset, arm: sa.arm });
        }
        continue;
      }
      entryPaths.push({
        insns: ex.visitedInsns,
        arms: ex.takenArms,
        smt2,
        truncatedByApprox: snap !== null,
      });
      for (let si = 0; si < ex.selectArms.length; si++) {
        const sa = ex.selectArms[si]!;
        const sqRes = buildWasmEntryWitnessQuery(
          ex.extraDecls.slice(0, sa.declCount),
          ex.extraAsserts.slice(0, sa.assertCount),
          [...sa.pathSnapshot, sa.cond],
        );
        if (!sqRes.ok) return sqRes;
        const sSmt2 = sqRes.smt2;
        if (sSmt2 !== null) {
          const sk = String(sa.image_offset) + ":" + String(sa.arm) + ":" + createHash("sha256").update(sSmt2).digest("hex");
          if (!seenSelectKeys.has(sk)) {
            seenSelectKeys.add(sk);
            selectArmQueries.push({
              image_offset: sa.image_offset,
              arm: sa.arm,
              smt2: sSmt2,
              insns: sa.insns,
            });
          }
        } else {
          mayReachViaCutpointOrApprox.push({ image_offset: sa.image_offset, arm: sa.arm });
        }
      }
      for (let pi = 0; pi < ex.armPrefixes.length; pi++) {
        const ap = ex.armPrefixes[pi]!;
        const pqRes = buildWasmEntryWitnessQuery(
          ex.extraDecls.slice(0, ap.declCount),
          ex.extraAsserts.slice(0, ap.assertCount),
          ap.pathSnapshot,
        );
        if (!pqRes.ok) return pqRes;
        const pSmt2 = pqRes.smt2;
        if (pSmt2 !== null) {
          const pk = String(ap.image_offset) + ":" + String(ap.arm) + ":" + createHash("sha256").update(pSmt2).digest("hex");
          if (!seenPrefixKeys.has(pk)) {
            seenPrefixKeys.add(pk);
            armPrefixQueries.push({ image_offset: ap.image_offset, arm: ap.arm, smt2: pSmt2 });
          }
        }
      }
    }
    for (let wi = 0; wi < entryRun.mergedBranchWitnesses.length; wi++) {
      const w = entryRun.mergedBranchWitnesses[wi] as WasmMergedBranchWitness;
      const qRes = buildWasmEntryWitnessQuery(w.extraDecls, w.extraAsserts, w.path);
      if (!qRes.ok) return qRes;
      if (w.path.length > 0 && qRes.smt2 === null) {
        for (let ai = 0; ai < w.arms.length; ai++) mayReachViaCutpointOrApprox.push(w.arms[ai]!);
        continue;
      }
      entryPaths.push({
        insns: w.insns,
        arms: w.arms,
        smt2: qRes.smt2,
        truncatedByApprox: false,
      });
    }
    pathCoveragePlan = {
      offsetsAreAbsolute: true,
      unconditionalInsns: entryRun.unconditionalInsns,
      entryPaths,
      selectArmQueries,
      armPrefixQueries,
      allBranchArms,
      mayReachViaCutpointOrApprox,
    };
  }

  // Build 2-copy relational divergence check plan whenever parameterized Relaxed SIMD choice sites
  // are present under an exact (non-havoc, non-opaque-bv, no-callee-summary) model.
  let relaxedDivergencePlan: RelaxedDivergencePlan | null = null;
  let hasAnyRelaxedChoice = false;
  for (let i = 0; i < entryRun.exits.length; i++) {
    if ((entryRun.exits[i] as WasmSymState).relaxedChoices.length > 0) {
      hasAnyRelaxedChoice = true;
      break;
    }
  }
  if (!hasAnyRelaxedChoice) {
    for (let h = 0; h < cutRuns.length && !hasAnyRelaxedChoice; h++) {
      const cr = cutRuns[h] as WasmCutRun;
      for (let i = 0; i < cr.exits.length; i++) {
        if ((cr.exits[i] as WasmSymState).relaxedChoices.length > 0) {
          hasAnyRelaxedChoice = true;
          break;
        }
      }
    }
  }
  if (
    hasAnyRelaxedChoice &&
    !interferenceHavoc &&
    !conditionalMode &&
    fpModel !== "opaque-bv" &&
    activeWasmCallees === null
  ) {
    const uniqueSites: RelaxedChoiceSiteInfo[] = [];
    const seenSiteKeys = new Set<string>();
    const collectSitesFromExits = (exits: readonly WasmSymState[]): void => {
      for (let ei = 0; ei < exits.length; ei++) {
        const ex = exits[ei] as WasmSymState;
        for (let ci = 0; ci < ex.relaxedChoices.length; ci++) {
          const ch = ex.relaxedChoices[ci] as WasmRelaxedChoiceRec;
          const sk = String(ch.image_offset) + ":" + String(ch.insn_index) + ":" + ch.role + ":" + ch.symbol;
          if (!seenSiteKeys.has(sk)) {
            seenSiteKeys.add(sk);
            uniqueSites.push({
              symbol: ch.symbol,
              mnemonic: ch.mnemonic,
              image_offset: ch.image_offset,
              insn_index: ch.insn_index,
              role: ch.role,
            });
          }
        }
      }
    };
    collectSitesFromExits(entryRun.exits);
    for (let h = 0; h < cutRuns.length; h++) {
      collectSitesFromExits((cutRuns[h] as WasmCutRun).exits);
    }

    const entryParamNameByLoc = new Map<string, string>();
    for (const [pName, loc] of paramBindings.entries()) {
      entryParamNameByLoc.set(loc, pName);
    }
    const entryParamSymbols: RelaxedDivergenceParamSymbol[] = [];
    for (let i = 0; i < funcType.params.length; i++) {
      const locKey = "local" + String(i);
      const pName = entryParamNameByLoc.get(locKey) ?? locKey;
      entryParamSymbols.push({
        name: pName,
        symbol: "w0_local" + String(i),
        sort: smtSortOfWasm(localTypes[i] as WasmSymType),
      });
    }

    const divQueries: RelaxedDivergenceQuery[] = [];
    const divAddrSort = isMemory64 ? "(_ BitVec 64)" : "(_ BitVec 32)";

    const stackValBvExpr = (v: StackVal): { sort: string; expr: string } => {
      if (v.type === "v128") {
        return { sort: "(_ BitVec 128)", expr: packBytesLeCompact(lanesOf(v), 0, 16) };
      }
      return { sort: smtSortOfWasm(v.type), expr: v.expr };
    };

    const makeRenameMap = (decls: readonly string[], suffix: string): Map<string, string> => {
      const names = extractDeclaredConstNames(decls);
      const m = new Map<string, string>();
      for (let i = 0; i < names.length; i++) {
        const nm = names[i] as string;
        m.set(nm, nm + suffix);
      }
      return m;
    };

    const commonPrefixLen = (a: readonly string[], b: readonly string[]): number => {
      const lim = a.length < b.length ? a.length : b.length;
      let k = 0;
      while (k < lim && a[k] === b[k]) k += 1;
      return k;
    };

    const mapChoices = (
      choices: readonly WasmRelaxedChoiceRec[],
      renameMap: ReadonlyMap<string, string>,
    ): RelaxedDivergenceQueryChoice[] => {
      const out: RelaxedDivergenceQueryChoice[] = [];
      for (let i = 0; i < choices.length; i++) {
        const c = choices[i] as WasmRelaxedChoiceRec;
        out.push({
          site: {
            symbol: c.symbol,
            mnemonic: c.mnemonic,
            image_offset: c.image_offset,
            insn_index: c.insn_index,
            role: c.role,
          },
          smtSymbol: renameMap.get(c.symbol) ?? c.symbol,
        });
      }
      return out;
    };

    const buildExtraWitnessLoads = (
      exA: WasmSymState,
      renameA: ReadonlyMap<string, string>,
      scope: "entry" | "cutpoint",
    ): {
      decls: string[];
      asserts: string[];
      inputs: RelaxedDivergenceParamSymbol[];
    } => {
      const decls: string[] = [];
      const asserts: string[] = [];
      const inputs: RelaxedDivergenceParamSymbol[] = [];
      if (scope !== "entry" || exA.initialMemLoads.length === 0) {
        return { decls, asserts, inputs };
      }
      for (let li = 0; li < exA.initialMemLoads.length; li++) {
        const ld = exA.initialMemLoads[li] as WasmInitialMemLoadRec;
        const aSym = "wdiv_load_" + String(li) + "_addr";
        const vSym = "wdiv_load_" + String(li) + "_val";
        decls.push("(declare-const " + aSym + " " + ld.addrSort + ")");
        decls.push("(declare-const " + vSym + " " + ld.valSort + ")");
        asserts.push("(assert (= " + aSym + " " + renameSmtSymbols(ld.addrExpr, renameA) + "))");
        asserts.push("(assert (= " + vSym + " " + renameSmtSymbols(ld.valExpr, renameA) + "))");
        inputs.push({ name: "mem_load_" + String(li) + "_addr", symbol: aSym, sort: ld.addrSort });
        inputs.push({ name: "mem_load_" + String(li) + "_val", symbol: vSym, sort: ld.valSort });
      }
      return { decls, asserts, inputs };
    };

    const pushDivQuery = (
      name: string,
      lines: readonly string[],
      meta: Omit<RelaxedDivergenceQuery, "name" | "smt2" | "sha256">,
    ): { ok: true } | { ok: false; code: string; message: string } => {
      const pruned = pruneDeadFpWitnesses(lines, meta.extraWitnessAsserts);
      const smt2 = pruned.join("\n") + "\n";
      if (smt2.length > MAX_VC_CHARS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `wasm relaxed divergence query '${name}' size (${String(smt2.length)}) exceeds cap of ${String(MAX_VC_CHARS)}`,
        };
      }
      totalSmtChars += smt2.length;
      if (totalSmtChars > MAX_TOTAL_SMT_CHARS) {
        return {
          ok: false,
          code: "prove-vc-budget",
          message: `total wasm SMT-LIB2 output (including relaxed divergence queries) exceeds cap of ${String(MAX_TOTAL_SMT_CHARS)}`,
        };
      }
      divQueries.push({
        name,
        smt2,
        sha256: sha256SmtText(smt2),
        ...meta,
      });
      return { ok: true };
    };

    const emitSegmentDivergence = (
      scope: "entry" | "cutpoint",
      segTag: string,
      segHeader: readonly string[],
      segPreAsserts: readonly string[],
      startMem: string,
      segParams: readonly RelaxedDivergenceParamSymbol[],
      exits: readonly WasmSymState[],
    ): { ok: true } | { ok: false; code: string; message: string } => {
      // 1. Cross-path branch divergence queries (checked first so branch divergence is reported directly)
      for (let i = 0; i < exits.length; i++) {
        const exA = exits[i] as WasmSymState;
        for (let j = i + 1; j < exits.length; j++) {
          const exB = exits[j] as WasmSymState;
          if (exA.relaxedChoices.length === 0 && exB.relaxedChoices.length === 0) continue;
          const lim = exA.branchTrace.length < exB.branchTrace.length ? exA.branchTrace.length : exB.branchTrace.length;
          let divK = -1;
          for (let k = 0; k < lim; k++) {
            const ba = exA.branchTrace[k] as WasmBranchTraceEntry;
            const bb = exB.branchTrace[k] as WasmBranchTraceEntry;
            if (ba.image_offset !== bb.image_offset || ba.arm !== bb.arm) {
              divK = k;
              break;
            }
          }
          if (divK < 0) continue;
          const ba = exA.branchTrace[divK] as WasmBranchTraceEntry;
          const bb = exB.branchTrace[divK] as WasmBranchTraceEntry;
          // Sound skip: if zero relaxed choices were executed prior to the first diverging branch,
          // both copies see identical operands at that branch and cannot diverge there.
          let hasChoiceBeforeSplit = false;
          for (let ci = 0; ci < exA.relaxedChoices.length; ci++) {
            if ((exA.relaxedChoices[ci] as WasmRelaxedChoiceRec).declIndex < ba.declCount) {
              hasChoiceBeforeSplit = true;
              break;
            }
          }
          if (!hasChoiceBeforeSplit) continue;

          const renameA = makeRenameMap(exA.extraDecls, "__a");
          const renameB = makeRenameMap(exB.extraDecls, "__b");
          const commonDecls = commonPrefixLen(exA.extraDecls, exB.extraDecls);
          const lines: string[] = [...segHeader];
          for (let k = 0; k < exA.extraDecls.length; k++) {
            lines.push(renameSmtSymbols(exA.extraDecls[k] as string, renameA));
          }
          for (let k = 0; k < exB.extraDecls.length; k++) {
            lines.push(renameSmtSymbols(exB.extraDecls[k] as string, renameB));
          }
          let returnSort: string | null = null;
          let retSymbolA: string | null = null;
          let retSymbolB: string | null = null;
          let retExprA: string | null = null;
          let retExprB: string | null = null;
          if (
            exA.loc.kind === "returned" && exB.loc.kind === "returned" &&
            exA.returned !== null && exB.returned !== null &&
            exA.returned.type === exB.returned.type
          ) {
            const rvA = stackValBvExpr(exA.returned);
            const rvB = stackValBvExpr(exB.returned);
            returnSort = rvA.sort;
            retSymbolA = "wdiv_ret_a";
            retSymbolB = "wdiv_ret_b";
            retExprA = renameSmtSymbols(rvA.expr, renameA);
            retExprB = renameSmtSymbols(rvB.expr, renameB);
            lines.push("(declare-const " + retSymbolA + " " + returnSort + ")");
            lines.push("(declare-const " + retSymbolB + " " + returnSort + ")");
          }
          for (let k = 0; k < segPreAsserts.length; k++) {
            lines.push("(assert " + (segPreAsserts[k] as string) + ")");
          }
          for (let k = 0; k < exA.extraAsserts.length; k++) {
            lines.push("(assert " + renameSmtSymbols(exA.extraAsserts[k] as string, renameA) + ")");
          }
          for (let k = 0; k < exA.path.length; k++) {
            lines.push("(assert " + renameSmtSymbols(exA.path[k] as string, renameA) + ")");
          }
          for (let k = 0; k < exB.extraAsserts.length; k++) {
            lines.push("(assert " + renameSmtSymbols(exB.extraAsserts[k] as string, renameB) + ")");
          }
          for (let k = 0; k < exB.path.length; k++) {
            lines.push("(assert " + renameSmtSymbols(exB.path[k] as string, renameB) + ")");
          }
          for (let k = 0; k < exA.sharedNanSyms.length; k++) {
            const nr = exA.sharedNanSyms[k] as WasmSharedNanRec;
            if (nr.declIndex < commonDecls) {
              const aName = renameA.get(nr.symbol);
              const bName = renameB.get(nr.symbol);
              if (aName !== undefined && bName !== undefined) {
                lines.push("(assert " + fpSharedNanWitnessConstraint(nr.sort, aName, bName) + ")");
              }
            }
          }
          if (retSymbolA !== null && retSymbolB !== null && retExprA !== null && retExprB !== null) {
            lines.push("(assert (= " + retSymbolA + " " + retExprA + "))");
            lines.push("(assert (= " + retSymbolB + " " + retExprB + "))");
          }
          lines.push("(check-sat)");

          const extraLoads = buildExtraWitnessLoads(exA, renameA, scope);
          const branchDetail: RelaxedDivergenceBranchDetail = {
            image_offset: ba.image_offset,
            insn_index: ba.insn_index,
            mnemonic: ba.mnemonic,
            arm_a: ba.arm,
            arm_b: bb.arm,
          };
          const pushed = pushDivQuery(
            "vc_relaxed_div_" + segTag + "_branch_" + String(i) + "_" + String(j),
            lines,
            {
              scope,
              kind: "branch",
              branch: branchDetail,
              returnSort,
              retSymbolA,
              retSymbolB,
              memAddrSymbol: null,
              memAddrSort: null,
              memByteSymbolA: null,
              memByteSymbolB: null,
              paramSymbols: segParams,
              choicesA: mapChoices(exA.relaxedChoices, renameA),
              choicesB: mapChoices(exB.relaxedChoices, renameB),
              extraWitnessDecls: extraLoads.decls,
              extraWitnessAsserts: extraLoads.asserts,
              extraWitnessInputs: extraLoads.inputs,
            },
          );
          if (!pushed.ok) return pushed;
        }
      }

      // 2. Same-path select, return, memory, trap, and cutpoint-state divergence queries
      for (let i = 0; i < exits.length; i++) {
        const ex = exits[i] as WasmSymState;
        if (ex.relaxedChoices.length === 0) continue;
        const renameA = makeRenameMap(ex.extraDecls, "__a");
        const renameB = makeRenameMap(ex.extraDecls, "__b");
        const choicesA = mapChoices(ex.relaxedChoices, renameA);
        const choicesB = mapChoices(ex.relaxedChoices, renameB);
        const extraLoads = buildExtraWitnessLoads(ex, renameA, scope);

        const sharedPrefixLines: string[] = [...segHeader];
        for (let k = 0; k < ex.extraDecls.length; k++) {
          sharedPrefixLines.push(renameSmtSymbols(ex.extraDecls[k] as string, renameA));
        }
        for (let k = 0; k < ex.extraDecls.length; k++) {
          sharedPrefixLines.push(renameSmtSymbols(ex.extraDecls[k] as string, renameB));
        }
        const sharedAssertLines: string[] = [];
        for (let k = 0; k < segPreAsserts.length; k++) {
          sharedAssertLines.push("(assert " + (segPreAsserts[k] as string) + ")");
        }
        for (let k = 0; k < ex.extraAsserts.length; k++) {
          sharedAssertLines.push("(assert " + renameSmtSymbols(ex.extraAsserts[k] as string, renameA) + ")");
        }
        for (let k = 0; k < ex.path.length; k++) {
          sharedAssertLines.push("(assert " + renameSmtSymbols(ex.path[k] as string, renameA) + ")");
        }
        for (let k = 0; k < ex.extraAsserts.length; k++) {
          sharedAssertLines.push("(assert " + renameSmtSymbols(ex.extraAsserts[k] as string, renameB) + ")");
        }
        for (let k = 0; k < ex.path.length; k++) {
          sharedAssertLines.push("(assert " + renameSmtSymbols(ex.path[k] as string, renameB) + ")");
        }
        for (let k = 0; k < ex.sharedNanSyms.length; k++) {
          const nr = ex.sharedNanSyms[k] as WasmSharedNanRec;
          const aName = renameA.get(nr.symbol);
          const bName = renameB.get(nr.symbol);
          if (aName !== undefined && bName !== undefined) {
            sharedAssertLines.push("(assert " + fpSharedNanWitnessConstraint(nr.sort, aName, bName) + ")");
          }
        }

        // 2a. select arm divergence
        for (let si = 0; si < ex.selectConds.length; si++) {
          const sc = ex.selectConds[si] as WasmSelectCondEntry;
          let hasPrior = false;
          for (let ci = 0; ci < ex.relaxedChoices.length; ci++) {
            if ((ex.relaxedChoices[ci] as WasmRelaxedChoiceRec).declIndex < sc.declCount) {
              hasPrior = true;
              break;
            }
          }
          if (!hasPrior) continue;
          const condA = renameSmtSymbols(sc.condExpr, renameA);
          const condB = renameSmtSymbols(sc.condExpr, renameB);
          const lines: string[] = [
            ...sharedPrefixLines,
            ...sharedAssertLines,
            "(assert " + condA + ")",
            "(assert (not " + condB + "))",
            "(check-sat)",
          ];
          const pushed = pushDivQuery(
            "vc_relaxed_div_" + segTag + "_select_" + String(i) + "_" + String(si),
            lines,
            {
              scope,
              kind: "branch",
              branch: {
                image_offset: sc.image_offset,
                insn_index: sc.insn_index,
                mnemonic: "select",
                arm_a: 1,
                arm_b: 0,
              },
              returnSort: null,
              retSymbolA: null,
              retSymbolB: null,
              memAddrSymbol: null,
              memAddrSort: null,
              memByteSymbolA: null,
              memByteSymbolB: null,
              paramSymbols: segParams,
              choicesA,
              choicesB,
              extraWitnessDecls: extraLoads.decls,
              extraWitnessAsserts: extraLoads.asserts,
              extraWitnessInputs: extraLoads.inputs,
            },
          );
          if (!pushed.ok) return pushed;
        }

        // 2b. return value divergence (check every return slot ret0..retN so multi-value
        // functions cannot hide hardware-dependent divergence in ret1+)
        if (ex.loc.kind === "returned") {
          const retVals: StackVal[] =
            ex.returnedValues !== undefined && ex.returnedValues !== null
              ? ex.returnedValues
              : ex.returned !== null
                ? [ex.returned]
                : [];
          for (let ri = 0; ri < retVals.length; ri++) {
            const rv = stackValBvExpr(retVals[ri] as StackVal);
            const retExprA = renameSmtSymbols(rv.expr, renameA);
            const retExprB = renameSmtSymbols(rv.expr, renameB);
            if (retExprA !== retExprB) {
              const lines: string[] = [
                ...sharedPrefixLines,
                "(declare-const wdiv_ret_a " + rv.sort + ")",
                "(declare-const wdiv_ret_b " + rv.sort + ")",
                ...sharedAssertLines,
                "(assert (= wdiv_ret_a " + retExprA + "))",
                "(assert (= wdiv_ret_b " + retExprB + "))",
                "(assert (not (= wdiv_ret_a wdiv_ret_b)))",
                "(check-sat)",
              ];
              const qName =
                ri === 0
                  ? "vc_relaxed_div_" + segTag + "_return_" + String(i)
                  : "vc_relaxed_div_" + segTag + "_return_" + String(i) + "_ret" + String(ri);
              const pushed = pushDivQuery(
                qName,
                lines,
                {
                  scope,
                  kind: "return",
                  branch: null,
                  returnSort: rv.sort,
                  retSymbolA: "wdiv_ret_a",
                  retSymbolB: "wdiv_ret_b",
                  memAddrSymbol: null,
                  memAddrSort: null,
                  memByteSymbolA: null,
                  memByteSymbolB: null,
                  paramSymbols: segParams,
                  choicesA,
                  choicesB,
                  extraWitnessDecls: extraLoads.decls,
                  extraWitnessAsserts: extraLoads.asserts,
                  extraWitnessInputs: extraLoads.inputs,
                },
              );
              if (!pushed.ok) return pushed;
            }
          }
        }

        // 2c. memory result divergence
        if (ex.mem !== startMem) {
          const memA = renameSmtSymbols(ex.mem, renameA);
          const memB = renameSmtSymbols(ex.mem, renameB);
          if (memA !== memB) {
            const lines: string[] = [
              ...sharedPrefixLines,
              "(declare-const wdiv_mem_addr " + divAddrSort + ")",
              "(declare-const wdiv_mem_a (_ BitVec 8))",
              "(declare-const wdiv_mem_b (_ BitVec 8))",
              ...sharedAssertLines,
              "(assert (= wdiv_mem_a (select " + memA + " wdiv_mem_addr)))",
              "(assert (= wdiv_mem_b (select " + memB + " wdiv_mem_addr)))",
              "(assert (not (= wdiv_mem_a wdiv_mem_b)))",
              "(check-sat)",
            ];
            const pushed = pushDivQuery(
              "vc_relaxed_div_" + segTag + "_mem_" + String(i),
              lines,
              {
                scope,
                kind: "memory",
                branch: null,
                returnSort: null,
                retSymbolA: null,
                retSymbolB: null,
                memAddrSymbol: "wdiv_mem_addr",
                memAddrSort: divAddrSort,
                memByteSymbolA: "wdiv_mem_a",
                memByteSymbolB: "wdiv_mem_b",
                paramSymbols: segParams,
                choicesA,
                choicesB,
                extraWitnessDecls: extraLoads.decls,
                extraWitnessAsserts: extraLoads.asserts,
                extraWitnessInputs: extraLoads.inputs,
              },
            );
            if (!pushed.ok) return pushed;
          }
        }

        // 2d. trap outcome divergence
        if (ex.trapChecks.length > 0) {
          const trapOk = ex.trapChecks.length === 1 ? (ex.trapChecks[0] as string) : "(and " + ex.trapChecks.join(" ") + ")";
          const trapA = renameSmtSymbols(trapOk, renameA);
          const trapB = renameSmtSymbols(trapOk, renameB);
          if (trapA !== trapB) {
            const lines: string[] = [
              ...sharedPrefixLines,
              ...sharedAssertLines,
              "(assert " + trapA + ")",
              "(assert (not " + trapB + "))",
              "(check-sat)",
            ];
            const pushed = pushDivQuery(
              "vc_relaxed_div_" + segTag + "_trap_" + String(i),
              lines,
              {
                scope,
                kind: "trap",
                branch: null,
                returnSort: null,
                retSymbolA: null,
                retSymbolB: null,
                memAddrSymbol: null,
                memAddrSort: null,
                memByteSymbolA: null,
                memByteSymbolB: null,
                paramSymbols: segParams,
                choicesA,
                choicesB,
                extraWitnessDecls: extraLoads.decls,
                extraWitnessAsserts: extraLoads.asserts,
                extraWitnessInputs: extraLoads.inputs,
              },
            );
            if (!pushed.ok) return pushed;
          }
        }

        // 2e. cutpoint handoff local-state divergence
        if (ex.loc.kind === "at") {
          const localDiffs: string[] = [];
          for (let li = 0; li < ex.locals.length; li++) {
            const lv = stackValBvExpr(ex.locals[li] as StackVal);
            const aExpr = renameSmtSymbols(lv.expr, renameA);
            const bExpr = renameSmtSymbols(lv.expr, renameB);
            if (aExpr !== bExpr) {
              localDiffs.push("(not (= " + aExpr + " " + bExpr + "))");
            }
          }
          if (localDiffs.length > 0) {
            const diffCond = localDiffs.length === 1 ? (localDiffs[0] as string) : "(or " + localDiffs.join(" ") + ")";
            const lines: string[] = [
              ...sharedPrefixLines,
              ...sharedAssertLines,
              "(assert " + diffCond + ")",
              "(check-sat)",
            ];
            const pushed = pushDivQuery(
              "vc_relaxed_div_" + segTag + "_cutstate_" + String(i),
              lines,
              {
                scope,
                kind: "cutpoint_state",
                branch: null,
                returnSort: null,
                retSymbolA: null,
                retSymbolB: null,
                memAddrSymbol: null,
                memAddrSort: null,
                memByteSymbolA: null,
                memByteSymbolB: null,
                paramSymbols: segParams,
                choicesA,
                choicesB,
                extraWitnessDecls: extraLoads.decls,
                extraWitnessAsserts: extraLoads.asserts,
                extraWitnessInputs: extraLoads.inputs,
              },
            );
            if (!pushed.ok) return pushed;
          }
        }
      }
      return { ok: true };
    };

    const entryDivRes = emitSegmentDivergence(
      "entry",
      "entry",
      baseHeader,
      preAsserts,
      "w0_mem",
      entryParamSymbols,
      entryRun.exits,
    );
    if (!entryDivRes.ok) return entryDivRes;

    for (let h = 0; h < cutRuns.length; h++) {
      const cr = cutRuns[h] as WasmCutRun;
      const cutTag = "loop_" + String(cr.cutIdx);
      const cutHeader: string[] = [...baseHeader, ...cr.lpDecls];
      const cutPreAsserts: string[] = [...preAsserts, ...cr.lpAsserts, cr.preInv, ...cr.roV128Asserts];
      const cutParams: RelaxedDivergenceParamSymbol[] = [...entryParamSymbols];
      const lpDeclNames = extractDeclaredConstNames(cr.lpDecls);
      const pfx = "wl_" + String(cr.cutIdx) + "_local";
      for (let di = 0; di < lpDeclNames.length; di++) {
        const nm = lpDeclNames[di] as string;
        if (nm.startsWith(pfx)) {
          const idxNum = Number(nm.slice(pfx.length));
          if (Number.isInteger(idxNum) && idxNum >= 0 && idxNum < localTypes.length) {
            cutParams.push({
              name: "local" + String(idxNum),
              symbol: nm,
              sort: smtSortOfWasm(localTypes[idxNum] as WasmSymType),
            });
          }
        }
      }
      const cutDivRes = emitSegmentDivergence(
        "cutpoint",
        cutTag,
        cutHeader,
        cutPreAsserts,
        "wl_" + String(cr.cutIdx) + "_mem",
        cutParams,
        cr.exits,
      );
      if (!cutDivRes.ok) return cutDivRes;
    }

    const planHash = createHash("sha256");
    for (let i = 0; i < divQueries.length; i++) {
      const dq = divQueries[i] as RelaxedDivergenceQuery;
      planHash.update(dq.name + "\n" + dq.smt2 + "\n---\n");
    }
    relaxedDivergencePlan = {
      sites: uniqueSites,
      queries: divQueries,
      planSha256: "sha256:" + planHash.digest("hex"),
    };
  }

  const setHash = createHash("sha256");
  for (let i = 0; i < vcs.length; i++) {
    const v = vcs[i] as SmtVc;
    setHash.update(v.name + "\n" + v.smt2 + "\n---\n");
  }

  let atomicsCount = 0;
  for (let i = 0; i < body.insns.length; i++) {
    if ((body.insns[i] as WasmInsn).opcode === 0xfe) atomicsCount += 1;
  }

  return {
    ok: true,
    vcs,
    vcSetSha256: "sha256:" + setHash.digest("hex"),
    codeSha256: sha256Bytes(moduleBytes),
    insnCount: body.insns.length,
    wasmFuncIndex: resolved.funcIndex,
    atomicsCount,
    sharedMemory: mem0IsShared,
    ...(allowThreads ? { concurrencyModel } : {}),
    ...(conditionalAssumptions !== null ? { conditionalAssumptions } : {}),
    ...(ownershipSha256 !== null ? { ownershipPartitionSha256: ownershipSha256 } : {}),
    ...(relyGuaranteeSha256 !== null ? { relyGuaranteeSha256: relyGuaranteeSha256 } : {}),
    pathCoveragePlan,
    relaxedDivergencePlan,
  };
}
