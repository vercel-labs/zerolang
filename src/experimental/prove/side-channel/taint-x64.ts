/**
 * x86-64 constant-time and secret-erasure taint verifier.
 *
 * Consumes the exact `DecodedInsn[]` and `FlowState[]` returned by `verifyLeafWithStates`
 * and runs a monotone two-point lattice (`0 = Public < 1 = Secret`) fixpoint in reverse
 * post-order over `buildCfg(insns)`.
 */
import type { DecodedInsn, MemAccess } from "../../../arch/insn.ts";
import type { RoutineContract } from "../../../catalog/schema.ts";
import { resolveCallTarget, type CallContext, type CallTarget } from "../../../verify/calls.ts";
import { buildCfg } from "../../../verify/cfg.ts";
import {
  frameAccessRange,
  isInt,
  isPtr,
  ptrBases,
  type FlowState,
  type PtrVal,
} from "../../../verify/domain.ts";
import { isX64FormCtEligible } from "../../../verify/isa-policy.ts";
import {
  REG64,
  gprIndex,
  normalizeReg,
  type LeafProfile,
} from "../../../verify/isa-profile.ts";
import { canonicalX64RegBase, type ProofHints } from "../hints.ts";
import type {
  RoutineSpec,
  SpecByteSpanRef,
  SpecParam,
  SpecResult,
  SpecSecretClassification,
  SpecSecretEraseMemory,
  SpecSecretOutput,
  SpecSecrets,
} from "../types.ts";
import {
  assumedCpuFeatureForModel,
  doitmListRevisionForModel,
  isPartialLane0VectorWrite,
  latencyTableSha256,
  lookupX64FlagSpec,
  lookupX64ImplicitSpec,
  lookupX64Latency,
  transferTablesSha256,
} from "./tables-x64.ts";
import {
  BYTES_PER_TAINT_INTERVAL,
  EMPTY_REGION_TAINT,
  UNIFORM_REGION_TAINT,
  firstUncoveredTaintedByte,
  normalizeByteIntervals,
  regionTaintAddRange,
  regionTaintEquals,
  regionTaintIsDirty,
  regionTaintJoin,
  regionTaintOverlapsRange,
  regionTaintSubtractRange,
  type ByteInterval as TaintByteInterval,
  type RegionTaintMap,
} from "./interval-map.ts";
import {
  FLAG_COUNT,
  FLAG_NAMES,
  LANE_FULL64,
  LANE_HIGH8,
  LANE_LOW16,
  LANE_LOW32,
  LANE_LOW8,
  VEC_LANE_128,
  VEC_LANE_256,
  VEC_LANE_512,
  type CalleeSideChannelSummary,
  type CtModelId,
  type DeclassifiedEntry,
  type SideChannelCallOptions,
  type SideChannelResult,
  type SideChannelViolation,
  type Tier2EraseObligation,
} from "./types.ts";

const MAX_RPO_PASSES = 64;
/** Aggregate byte cap across all allocated taint buffers in one verification run (16 MiB). */
export const MAX_TAINT_MEMORY_BYTES = 16 * 1024 * 1024;
const GPR_COUNT = 16;
const VEC_COUNT = 32;
const KMASK_COUNT = 8;

type TaintMemBudget = {
  used: number;
  limit: number;
  exceeded: boolean;
};

function allocTrackedU8(budget: TaintMemBudget, len: number): Uint8Array | null {
  if (len <= 0) return new Uint8Array(0);
  if (budget.used + len > budget.limit) {
    budget.exceeded = true;
    return null;
  }
  budget.used += len;
  return new Uint8Array(len);
}

function cloneTrackedU8(budget: TaintMemBudget, src: Uint8Array): Uint8Array | null {
  const out = allocTrackedU8(budget, src.length);
  if (out === null) return null;
  out.set(src);
  return out;
}

type SubRegSpec = {
  gprIdx: number;
  lanes: number;
  clearsUpper32: boolean;
};

function parseSubReg(name: string): SubRegSpec | null {
  const idx = gprIndex(name);
  if (idx < 0) return null;
  if (name === "ah" || name === "ch" || name === "dh" || name === "bh") {
    return { gprIdx: idx, lanes: LANE_HIGH8, clearsUpper32: false };
  }
  if (
    name === "al" || name === "cl" || name === "dl" || name === "bl" ||
    name === "spl" || name === "bpl" || name === "sil" || name === "dil" ||
    name.endsWith("b")
  ) {
    return { gprIdx: idx, lanes: LANE_LOW8, clearsUpper32: false };
  }
  if (
    name === "ax" || name === "cx" || name === "dx" || name === "bx" ||
    name === "sp" || name === "bp" || name === "si" || name === "di" ||
    name.endsWith("w")
  ) {
    return { gprIdx: idx, lanes: LANE_LOW16, clearsUpper32: false };
  }
  if (
    name === "eax" || name === "ecx" || name === "edx" || name === "ebx" ||
    name === "esp" || name === "ebp" || name === "esi" || name === "edi" ||
    name.endsWith("d")
  ) {
    return { gprIdx: idx, lanes: LANE_LOW32, clearsUpper32: true };
  }
  return { gprIdx: idx, lanes: LANE_FULL64, clearsUpper32: false };
}

type VecRegSpec = {
  vecIdx: number;
  lanes: number;
  width: 128 | 256 | 512;
};

function parseVecReg(name: string): VecRegSpec | null {
  if (name.startsWith("xmm")) {
    const n = Number(name.slice(3));
    if (Number.isInteger(n) && n >= 0 && n < VEC_COUNT) {
      return { vecIdx: n, lanes: VEC_LANE_128, width: 128 };
    }
  }
  if (name.startsWith("ymm")) {
    const n = Number(name.slice(3));
    if (Number.isInteger(n) && n >= 0 && n < VEC_COUNT) {
      return { vecIdx: n, lanes: VEC_LANE_256, width: 256 };
    }
  }
  if (name.startsWith("zmm")) {
    const n = Number(name.slice(3));
    if (Number.isInteger(n) && n >= 0 && n < VEC_COUNT) {
      return { vecIdx: n, lanes: VEC_LANE_512, width: 512 };
    }
  }
  return null;
}

function parseKmaskReg(name: string): number {
  if (name.length === 2 && name.charCodeAt(0) === 0x6b) {
    const d = name.charCodeAt(1) - 0x30;
    if (d >= 0 && d < KMASK_COUNT) return d;
  }
  return -1;
}

function flagIdxByName(name: string): number {
  for (let i = 0; i < FLAG_NAMES.length; i++) {
    if (FLAG_NAMES[i] === name) return i;
  }
  return -1;
}

type RegionMeta = {
  regionId: string;
  paramName: string;
  writable: boolean;
  fixedSpan: number | null;
  spanParam: string | null;
  spanParamRegIdx: number;
};

function resolveCanonicalRegionSpan(p: SpecParam & { kind: "ptr" }): { fixedSpan: number | null; spanParam: string | null } {
  // Refuse conflicting dual span declarations fail-closed and follow canonical `spanExpr` order.
  if (p.spanParam !== null && p.fixedSpan !== null) {
    return { fixedSpan: null, spanParam: null };
  }
  if (p.spanExpr !== null) {
    if (p.spanExpr.op === "const") return { fixedSpan: p.spanExpr.value, spanParam: null };
    if (p.spanExpr.op === "param") return { fixedSpan: null, spanParam: p.spanExpr.name };
    return { fixedSpan: null, spanParam: null };
  }
  return { fixedSpan: p.fixedSpan, spanParam: p.spanParam };
}

function hasOtherSecretAlias(
  regions: Uint8Array,
  rIdx: number,
  aliasMatrix: readonly (readonly boolean[])[],
): boolean {
  const row = aliasMatrix[rIdx] as readonly boolean[];
  for (let j = 0; j < regions.length; j++) {
    if (j !== rIdx && row[j] === true && (regions[j] as number) !== 0) return true;
  }
  return false;
}

function flowStateProvesLenCoversSpanParam(
  flowState: FlowState,
  lenRegIdx: number,
  meta: RegionMeta,
): boolean {
  if (lenRegIdx < 0 || meta.spanParam === null) return false;
  const lv = flowState.regs[lenRegIdx];
  if (meta.regionId === flowState.lengthRegion && lv !== undefined && isInt(lv)) {
    if (lv.minMinusLen !== null && lv.minMinusLen >= 0) return true;
  }
  if (meta.spanParamRegIdx >= 0 && flowState.written[meta.spanParamRegIdx] === false) {
    if (lenRegIdx === meta.spanParamRegIdx) return true;
    const diffs = flowState.regDiffs;
    if (diffs !== undefined) {
      for (let i = 0; i < diffs.length; i++) {
        const d = diffs[i]!;
        if (d.a === lenRegIdx && d.b === meta.spanParamRegIdx && d.delta >= 0) return true;
        if (d.b === lenRegIdx && d.a === meta.spanParamRegIdx && d.delta <= 0) return true;
      }
    }
  }
  return false;
}

function calleeOutputsOverlapErase(
  calleeSecOuts: readonly SpecSecretOutput[],
  ptrName: string,
  eraseOff: SpecSecretEraseMemory["offBytes"],
  eraseLen: SpecSecretEraseMemory["lenBytes"],
): boolean {
  for (let i = 0; i < calleeSecOuts.length; i++) {
    const o = calleeSecOuts[i] as SpecSecretOutput;
    if (o.ptr !== ptrName) continue;
    if (
      o.offBytes.kind === "const" &&
      o.lenBytes.kind === "const" &&
      eraseOff.kind === "const" &&
      eraseLen.kind === "const"
    ) {
      const oEnd = o.offBytes.value + o.lenBytes.value;
      const eEnd = eraseOff.value + eraseLen.value;
      if (o.offBytes.value < eEnd && eraseOff.value < oEnd) return true;
    } else {
      return true;
    }
  }
  return false;
}

type TaintState = {
  gpr: Uint8Array;
  vec: Uint8Array;
  kmask: Uint8Array;
  flags: Uint8Array;
  /** Lazily allocated COW stack taint map (`null` means every stack byte is public/0). */
  stack: Uint8Array | null;
  regions: Uint8Array;
  /** Symbolic disjoint byte-interval taint maps per region (supports any fixed span and dynamic concrete spans). */
  regionMaps: RegionTaintMap[];
};

const FIXED_HEADER_BYTES = GPR_COUNT + VEC_COUNT + KMASK_COUNT + FLAG_COUNT;

function chargeIntervalsBudget(budget: TaintMemBudget, map: RegionTaintMap): boolean {
  if (map.uniform || map.intervals.length === 0) return true;
  const bytes = map.intervals.length * BYTES_PER_TAINT_INTERVAL;
  if (budget.used + bytes > budget.limit) {
    budget.exceeded = true;
    return false;
  }
  budget.used += bytes;
  return true;
}

function allocTaintState(regionsMeta: readonly RegionMeta[], budget: TaintMemBudget): TaintState | null {
  const hdrBytes = FIXED_HEADER_BYTES + regionsMeta.length;
  if (budget.used + hdrBytes > budget.limit) {
    budget.exceeded = true;
    return null;
  }
  budget.used += hdrBytes;
  const regionMaps: RegionTaintMap[] = [];
  for (let i = 0; i < regionsMeta.length; i++) {
    regionMaps.push(EMPTY_REGION_TAINT);
  }
  return {
    gpr: new Uint8Array(GPR_COUNT),
    vec: new Uint8Array(VEC_COUNT),
    kmask: new Uint8Array(KMASK_COUNT),
    flags: new Uint8Array(FLAG_COUNT),
    stack: null,
    regions: new Uint8Array(regionsMeta.length),
    regionMaps,
  };
}

function cloneTaintState(src: TaintState, budget: TaintMemBudget): TaintState | null {
  const hdrBytes = FIXED_HEADER_BYTES + src.regions.length;
  if (budget.used + hdrBytes > budget.limit) {
    budget.exceeded = true;
    return null;
  }
  budget.used += hdrBytes;
  const gpr = new Uint8Array(src.gpr.length); gpr.set(src.gpr);
  const vec = new Uint8Array(src.vec.length); vec.set(src.vec);
  const kmask = new Uint8Array(src.kmask.length); kmask.set(src.kmask);
  const flags = new Uint8Array(src.flags.length); flags.set(src.flags);
  const regions = new Uint8Array(src.regions.length); regions.set(src.regions);
  // Share immutable `RegionTaintMap` entries and COW stack array until mutated.
  const rm: RegionTaintMap[] = [];
  for (let i = 0; i < src.regionMaps.length; i++) {
    rm.push(src.regionMaps[i] as RegionTaintMap);
  }
  return {
    gpr,
    vec,
    kmask,
    flags,
    stack: src.stack,
    regions,
    regionMaps: rm,
  };
}

function ensureWritableStack(st: TaintState, maxStack: number, budget: TaintMemBudget): Uint8Array | null {
  if (maxStack <= 0) return null;
  if (st.stack === null) {
    const arr = allocTrackedU8(budget, maxStack);
    if (arr === null) return null;
    st.stack = arr;
    return arr;
  }
  const copy = cloneTrackedU8(budget, st.stack);
  if (copy === null) return null;
  st.stack = copy;
  return copy;
}

function joinTaintInto(
  dst: TaintState,
  src: TaintState,
  regionsMeta: readonly RegionMeta[],
  budget: TaintMemBudget,
): boolean {
  let changed = false;
  for (let i = 0; i < dst.gpr.length; i++) {
    const n = (dst.gpr[i] as number) | (src.gpr[i] as number);
    if (n !== dst.gpr[i]) { dst.gpr[i] = n; changed = true; }
  }
  for (let i = 0; i < dst.vec.length; i++) {
    const n = (dst.vec[i] as number) | (src.vec[i] as number);
    if (n !== dst.vec[i]) { dst.vec[i] = n; changed = true; }
  }
  for (let i = 0; i < dst.kmask.length; i++) {
    const n = (dst.kmask[i] as number) | (src.kmask[i] as number);
    if (n !== dst.kmask[i]) { dst.kmask[i] = n; changed = true; }
  }
  for (let i = 0; i < dst.flags.length; i++) {
    const n = (dst.flags[i] as number) | (src.flags[i] as number);
    if (n !== dst.flags[i]) { dst.flags[i] = n; changed = true; }
  }
  if (src.stack !== null && dst.stack !== src.stack) {
    if (dst.stack === null) {
      let anyDirty = false;
      for (let i = 0; i < src.stack.length; i++) {
        if ((src.stack[i] as number) !== 0) { anyDirty = true; break; }
      }
      if (anyDirty) {
        dst.stack = src.stack;
        changed = true;
      }
    } else {
      let needsWrite = false;
      for (let i = 0; i < dst.stack.length; i++) {
        if (((dst.stack[i] as number) | (src.stack[i] as number)) !== (dst.stack[i] as number)) {
          needsWrite = true;
          break;
        }
      }
      if (needsWrite) {
        const merged = cloneTrackedU8(budget, dst.stack);
        if (merged === null) return false;
        for (let i = 0; i < merged.length; i++) {
          merged[i] = (merged[i] as number) | (src.stack[i] as number);
        }
        dst.stack = merged;
        changed = true;
      }
    }
  }
  for (let i = 0; i < dst.regionMaps.length; i++) {
    const dm = dst.regionMaps[i] as RegionTaintMap;
    const sm = src.regionMaps[i] as RegionTaintMap;
    if (dm === sm) continue;
    const joined = regionTaintJoin(dm, sm, (regionsMeta[i] as RegionMeta).fixedSpan);
    if (!regionTaintEquals(dm, joined)) {
      if (!chargeIntervalsBudget(budget, joined)) return false;
      dst.regionMaps[i] = joined;
      dst.regions[i] = regionTaintIsDirty(joined) ? 1 : 0;
      changed = true;
    }
  }
  return changed;
}

function fail(
  code: string,
  insn: DecodedInsn | null,
  invariant: string,
  detail: string,
  message: string,
): SideChannelViolation {
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    opName: insn === null ? "" : insn.opName,
    violatedInvariant: invariant,
    detail,
    message,
  };
}

function readGprTaint(st: TaintState, name: string): number {
  const sr = parseSubReg(name);
  if (sr === null) return 0;
  return ((st.gpr[sr.gprIdx] as number) & sr.lanes) !== 0 ? 1 : 0;
}

function readAnyRegTaint(st: TaintState, name: string): number {
  const sr = parseSubReg(name);
  if (sr !== null) return ((st.gpr[sr.gprIdx] as number) & sr.lanes) !== 0 ? 1 : 0;
  const vr = parseVecReg(name);
  if (vr !== null) return ((st.vec[vr.vecIdx] as number) & vr.lanes) !== 0 ? 1 : 0;
  const kr = parseKmaskReg(name);
  if (kr >= 0) return (st.kmask[kr] as number) !== 0 ? 1 : 0;
  return 0;
}

function writeGprTaint(st: TaintState, name: string, taint: number): boolean {
  const sr = parseSubReg(name);
  if (sr === null) return false;
  let cur = st.gpr[sr.gprIdx] as number;
  if (taint !== 0) {
    cur |= sr.lanes;
  } else {
    cur &= ~sr.lanes;
  }
  if (sr.clearsUpper32) {
    cur &= ~0x8;
  }
  st.gpr[sr.gprIdx] = cur & 0xf;
  return true;
}

function writeVecTaint(
  st: TaintState,
  name: string,
  taint: number,
  isVexOrEvex: boolean,
  isPartialLane0: boolean,
): boolean {
  const vr = parseVecReg(name);
  if (vr === null) return false;
  let cur = st.vec[vr.vecIdx] as number;
  if (isPartialLane0) {
    if (taint !== 0) cur |= VEC_LANE_128;
    st.vec[vr.vecIdx] = cur & 0x7;
    return true;
  }
  if (isVexOrEvex) {
    st.vec[vr.vecIdx] = taint !== 0 ? vr.lanes : 0;
    return true;
  }
  // Legacy SSE preserves upper lanes (128..511)
  if (taint !== 0) {
    cur |= vr.lanes;
  } else {
    cur &= ~vr.lanes;
  }
  st.vec[vr.vecIdx] = cur & 0x7;
  return true;
}

function readFlagsMaskTaint(st: TaintState, mask: number): number {
  for (let i = 0; i < FLAG_COUNT; i++) {
    if ((mask & (1 << i)) !== 0 && (st.flags[i] as number) !== 0) {
      return 1;
    }
  }
  return 0;
}

function applyFlagSpec(st: TaintState, readMask: number, definedMask: number, undefinedMask: number, tOut: number): void {
  void readMask;
  for (let i = 0; i < FLAG_COUNT; i++) {
    const bit = 1 << i;
    if ((definedMask & bit) !== 0) {
      st.flags[i] = tOut;
    } else if ((undefinedMask & bit) !== 0) {
      st.flags[i] = (st.flags[i] as number) | tOut;
    }
  }
}

function computeRpo(cfgSucc: readonly (readonly number[])[], count: number): { reachable: boolean[]; rpo: number[] } {
  const reachable: boolean[] = [];
  for (let i = 0; i < count; i++) reachable.push(false);
  const post: number[] = [];
  if (count === 0) return { reachable, rpo: [] };

  // Iterative DFS to avoid call-stack overflow on large modules.
  const stackNode: number[] = [0];
  const stackIdx: number[] = [0];
  reachable[0] = true;
  while (stackNode.length > 0) {
    const top = stackNode.length - 1;
    const u = stackNode[top] as number;
    const si = stackIdx[top] as number;
    const succs = cfgSucc[u] as readonly number[];
    if (si < succs.length) {
      stackIdx[top] = si + 1;
      const v = succs[si] as number;
      if (v >= 0 && v < count && !reachable[v]) {
        reachable[v] = true;
        stackNode.push(v);
        stackIdx.push(0);
      }
    } else {
      stackNode.pop();
      stackIdx.pop();
      post.push(u);
    }
  }
  post.reverse();
  return { reachable, rpo: post };
}

function isDisjointPair(pairs: readonly [string, string][], a: string, b: string): boolean {
  for (let i = 0; i < pairs.length; i++) {
    const p = pairs[i] as [string, string];
    if ((p[0] === a && p[1] === b) || (p[0] === b && p[1] === a)) return true;
  }
  return false;
}

function findRegionIndexById(meta: readonly RegionMeta[], id: string): number {
  for (let i = 0; i < meta.length; i++) {
    if ((meta[i] as RegionMeta).regionId === id) return i;
  }
  return -1;
}

function findRegionIndexByParam(meta: readonly RegionMeta[], paramName: string): number {
  for (let i = 0; i < meta.length; i++) {
    if ((meta[i] as RegionMeta).paramName === paramName) return i;
  }
  return -1;
}

function isVexOrEvexClass(opClass: string): boolean {
  return opClass.startsWith("avx_") || opClass.startsWith("evex_");
}

function isExactSelfClear(insn: DecodedInsn): boolean {
  if (insn.memAccess.length > 0) return false;
  const op = insn.opName;
  if (op === "xor" || op === "sub") {
    // Exact subregister spelling match (rejects `xor al, ah` and `sub al, ah`).
    return insn.dstReg !== null && insn.srcReg !== null && insn.dstReg === insn.srcReg;
  }
  if (op === "and" && insn.dstReg !== null && insn.srcReg === null && insn.immediate === 0) {
    return true;
  }
  if (op === "mov" && insn.dstReg !== null && insn.srcReg === null && insn.immediate !== null) {
    return true;
  }
  if (
    op === "pxor" || op === "xorps" || op === "xorpd" || op === "pandn" ||
    op === "psubb" || op === "psubw" || op === "psubd" || op === "psubq"
  ) {
    return insn.dstReg !== null && insn.srcReg !== null && insn.dstReg === insn.srcReg;
  }
  if (
    op === "vpxor" || op === "vpxord" || op === "vpxorq" ||
    op === "vpandn" || op === "vpandnd" || op === "vpandnq" ||
    op === "vpsubb" || op === "vpsubw" || op === "vpsubd" || op === "vpsubq"
  ) {
    for (let i = 0; i < insn.readsRegs.length; i++) {
      if (parseKmaskReg(insn.readsRegs[i] as string) >= 0) return false;
    }
    return insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null && insn.srcReg === insn.srcReg2;
  }
  if (
    op === "kxorb" || op === "kxorw" || op === "kxord" || op === "kxorq" ||
    op === "kandnb" || op === "kandnw" || op === "kandnd" || op === "kandnq"
  ) {
    return insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null && insn.srcReg === insn.srcReg2;
  }
  return false;
}

function checkMemAddrPublic(st: TaintState, insn: DecodedInsn, access: MemAccess): SideChannelViolation | null {
  // AVX-512 masked memory operations suppress memory faults and cache-line touches per opmask lane,
  // so a secret-tainted opmask register (k1-k7) leaks secrets through memory access footprint. That
  // leak does not depend on where the bytes live, so the mask check runs before the RIP-relative
  // exemption below: a masked load from pinned constant data still leaks its mask.
  // Plain unmasked `kmov* [mem], kN` stores a mask value to a public address and is dataflow, not masked memory.
  if (insn.opClass !== "kmask") {
    for (let i = 0; i < insn.readsRegs.length; i++) {
      const rr = insn.readsRegs[i] as string;
      if (parseKmaskReg(rr) >= 0 && readAnyRegTaint(st, rr) !== 0) {
        return fail(
          "ct-secret-mem-addr",
          insn,
          "constant-time",
          "opmask:" + rr,
          `masked memory access opmask register '${rr}' depends on secret data at 0x${insn.offset.toString(16)}`,
        );
      }
    }
  }
  if (access.ripRelative) return null;
  if (access.base !== null && readGprTaint(st, access.base) !== 0) {
    return fail(
      "ct-secret-mem-addr",
      insn,
      "constant-time",
      "base:" + access.base,
      `memory address base register '${access.base}' depends on secret data at 0x${insn.offset.toString(16)}`,
    );
  }
  if (access.index !== null && readGprTaint(st, access.index) !== 0) {
    return fail(
      "ct-secret-mem-addr",
      insn,
      "constant-time",
      "index:" + access.index,
      `memory address index register '${access.index}' depends on secret data at 0x${insn.offset.toString(16)}`,
    );
  }
  return null;
}

function resolveAccessOffset(flowState: FlowState, ptr: PtrVal, access: MemAccess): number | null {
  if (ptr.offLo !== ptr.offHi) return null;
  let off = ptr.offLo + access.disp;
  if (access.index !== null) {
    const idxReg = gprIndex(access.index);
    if (idxReg < 0) return null;
    const iv = flowState.regs[idxReg];
    if (iv === undefined || !isInt(iv) || iv.lo !== iv.hi) return null;
    off += iv.lo * access.scale;
  }
  return off >= 0 ? off : null;
}

function readMemTaint(
  st: TaintState,
  flowState: FlowState,
  access: MemAccess,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
): number {
  if (access.ripRelative) return 0;
  if (access.base === null) return 1;
  const normBase = normalizeReg(access.base);
  if (normBase === "rsp") {
    if (st.stack === null) return 0;
    const range = frameAccessRange(flowState.frame, access.disp, access.width);
    for (let d = range.lo; d <= range.hi; d++) {
      if (d >= 1 && d <= st.stack.length && (st.stack[d - 1] as number) !== 0) {
        return 1;
      }
    }
    return 0;
  }
  const baseIdx = gprIndex(normBase);
  if (baseIdx < 0) return 1;
  const val = flowState.regs[baseIdx];
  if (val === undefined || !isPtr(val)) return 1;
  const bases = ptrBases(val);

  // If unambiguous single region with singleton offset and no tainted distinct alias, query exact intervals.
  if (bases.length === 1) {
    const rIdx = findRegionIndexById(regionsMeta, bases[0] as string);
    if (rIdx >= 0) {
      const meta = regionsMeta[rIdx] as RegionMeta;
      const off = resolveAccessOffset(flowState, val, access);
      if (off !== null && (meta.fixedSpan === null || off + access.width <= meta.fixedSpan)) {
        if (!hasOtherSecretAlias(st.regions, rIdx, aliasMatrix)) {
          return regionTaintOverlapsRange(st.regionMaps[rIdx] as RegionTaintMap, off, off + access.width) ? 1 : 0;
        }
      }
    }
  }

  for (let i = 0; i < bases.length; i++) {
    const rIdx = findRegionIndexById(regionsMeta, bases[i] as string);
    if (rIdx < 0) return 1;
    const row = aliasMatrix[rIdx] as readonly boolean[];
    for (let j = 0; j < regionsMeta.length; j++) {
      if (row[j] === true && (st.regions[j] as number) !== 0) {
        return 1;
      }
    }
  }
  return 0;
}

function writeMemTaint(
  st: TaintState,
  flowState: FlowState,
  access: MemAccess,
  taint: number,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  maxStack: number,
  budget: TaintMemBudget,
): void {
  if (access.ripRelative || access.base === null) return;
  const normBase = normalizeReg(access.base);
  if (normBase === "rsp") {
    if (taint === 0 && st.stack === null) return;
    const range = frameAccessRange(flowState.frame, access.disp, access.width);
    const lo = range.lo < 1 ? 1 : range.lo;
    const hi = range.hi > maxStack ? maxStack : range.hi;
    if (lo > hi) return;
    if (st.stack !== null) {
      let changes = false;
      for (let d = lo; d <= hi; d++) {
        if ((st.stack[d - 1] as number) !== taint) { changes = true; break; }
      }
      if (!changes) return;
    }
    const stk = ensureWritableStack(st, maxStack, budget);
    if (stk === null) return;
    for (let d = lo; d <= hi; d++) {
      stk[d - 1] = taint;
    }
    return;
  }
  const baseIdx = gprIndex(normBase);
  if (baseIdx < 0) return;
  const val = flowState.regs[baseIdx];
  if (val === undefined || !isPtr(val)) return;
  const bases = ptrBases(val);

  if (taint !== 0) {
    for (let i = 0; i < bases.length; i++) {
      const rIdx = findRegionIndexById(regionsMeta, bases[i] as string);
      if (rIdx < 0) continue;
      const row = aliasMatrix[rIdx] as readonly boolean[];
      for (let j = 0; j < regionsMeta.length; j++) {
        if (row[j] !== true) continue;
        const jMeta = regionsMeta[j] as RegionMeta;
        const off = bases.length === 1 && j === rIdx ? resolveAccessOffset(flowState, val, access) : null;
        if (off !== null && (jMeta.fixedSpan === null || off + access.width <= jMeta.fixedSpan)) {
          const updated = regionTaintAddRange(st.regionMaps[j] as RegionTaintMap, off, off + access.width, jMeta.fixedSpan);
          if (!chargeIntervalsBudget(budget, updated)) return;
          st.regionMaps[j] = updated;
          st.regions[j] = 1;
        } else {
          st.regionMaps[j] = UNIFORM_REGION_TAINT;
          st.regions[j] = 1;
        }
      }
    }
    return;
  }

  // Public store: exact strong interval subtraction for unambiguous region, singleton offset, no secret alias.
  if (bases.length === 1) {
    const rIdx = findRegionIndexById(regionsMeta, bases[0] as string);
    if (rIdx >= 0) {
      const meta = regionsMeta[rIdx] as RegionMeta;
      const curMap = st.regionMaps[rIdx] as RegionTaintMap;
      if (!regionTaintIsDirty(curMap)) return;
      const off = resolveAccessOffset(flowState, val, access);
      if (off !== null && (meta.fixedSpan === null || off + access.width <= meta.fixedSpan)) {
        if (!hasOtherSecretAlias(st.regions, rIdx, aliasMatrix)) {
          const updated = regionTaintSubtractRange(curMap, off, off + access.width, meta.fixedSpan);
          if (!chargeIntervalsBudget(budget, updated)) return;
          st.regionMaps[rIdx] = updated;
          st.regions[rIdx] = regionTaintIsDirty(updated) ? 1 : 0;
        }
      }
    }
  }
}

type StepOutcome = { ok: true; next: TaintState } | SideChannelViolation;

function findCalleeSummary(
  summaries: readonly CalleeSideChannelSummary[] | undefined,
  rangeId: string,
  entryOffset: number,
): CalleeSideChannelSummary | null {
  if (summaries === undefined) return null;
  for (let i = 0; i < summaries.length; i++) {
    const s = summaries[i] as CalleeSideChannelSummary;
    /* A summary proves the entry it was run from and nothing before it. A call that enters
     * an interior offset skips whatever the range's own entry does first, so the entry-0
     * summary is not the proof for that call: the offset has to match. */
    if (s.rangeId === rangeId && (s.entryOffset ?? 0) === entryOffset) return s;
  }
  return null;
}

/** The offset a resolved call or tail call enters its target at. */
function callEntryOffset(insn: DecodedInsn, ctx: CallContext, target: CallTarget): number {
  const rel = insn.branchTarget;
  if (rel === null) return -1;
  return ctx.callerVa + rel - target.entryVa;
}

function validateCalleeSummary(
  insn: DecodedInsn,
  target: CallTarget,
  summary: CalleeSideChannelSummary | null,
  entryOffset: number,
  model: CtModelId,
  expectedLatSha: string,
  expectedTransferSha: string,
): SideChannelViolation | null {
  const entry = entryOffset === 0 ? "" : " for entry +" + String(entryOffset);
  if (summary === null) {
    return fail(
      "ct-callee-unverified",
      insn,
      "interprocedural",
      target.rangeId,
      `callee '${target.rangeId}' has no verified side-channel summary${entry} at 0x${insn.offset.toString(16)}`,
    );
  }
  if (!summary.constantTime || summary.secretErasure !== "proved") {
    return fail(
      "ct-callee-unverified",
      insn,
      "interprocedural",
      target.rangeId,
      `callee '${target.rangeId}' is not proved constant-time and secret-erasing at 0x${insn.offset.toString(16)}`,
    );
  }
  if (summary.codeSha256 !== target.contract.code_sha256) {
    return fail(
      "ct-callee-unverified",
      insn,
      "interprocedural",
      target.rangeId,
      `callee '${target.rangeId}' summary code_sha256 disagrees with pinned contract at 0x${insn.offset.toString(16)}`,
    );
  }
  if (
    summary.model !== model ||
    summary.latencyTableSha256 !== expectedLatSha ||
    summary.transferTablesSha256 !== expectedTransferSha
  ) {
    return fail(
      "ct-callee-model-mismatch",
      insn,
      "interprocedural",
      target.rangeId,
      `callee '${target.rangeId}' summary timing model or table digest disagrees with caller model '${model}' at 0x${insn.offset.toString(16)}`,
    );
  }
  return null;
}

function checkCallSiteAndArgs(
  pre: TaintState,
  insn: DecodedInsn,
  flowState: FlowState,
  target: CallTarget,
  summary: CalleeSideChannelSummary,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  isTailCall: boolean,
): SideChannelViolation | null {
  const calleeParams = target.contract.abi.params;
  const calleeParamGprs = new Set<number>();
  for (let i = 0; i < calleeParams.length; i++) {
    const cp = calleeParams[i] as (typeof calleeParams)[number];
    const idx = gprIndex(cp.reg);
    if (idx >= 0) calleeParamGprs.add(idx);
  }
  // 1. Cleanliness check: every non-parameter GPR, vector, mask, and flag must be Public.
  // A callee's standalone proof seeds all non-parameter registers (including callee-preserved ones)
  // and flags as Public, so passing secret taint in any of them could let the callee branch on it.
  for (let g = 0; g < GPR_COUNT; g++) {
    const rName = REG64[g] as string;
    if (calleeParamGprs.has(g)) continue;
    if ((pre.gpr[g] as number) !== 0) {
      return fail(
        "ct-callee-dirty-call-site",
        insn,
        "interprocedural",
        rName + ":" + formatLaneRange(pre.gpr[g] as number),
        `non-parameter register '${rName}' holds secret taint at ${isTailCall ? "tail-call" : "call"} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }
  for (let v = 0; v < VEC_COUNT; v++) {
    if ((pre.vec[v] as number) !== 0) {
      return fail(
        "ct-callee-dirty-call-site",
        insn,
        "interprocedural",
        "zmm" + String(v),
        `vector register 'zmm${String(v)}' holds secret taint at ${isTailCall ? "tail-call" : "call"} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }
  for (let k = 0; k < KMASK_COUNT; k++) {
    if ((pre.kmask[k] as number) !== 0) {
      return fail(
        "ct-callee-dirty-call-site",
        insn,
        "interprocedural",
        "k" + String(k),
        `opmask register 'k${String(k)}' holds secret taint at ${isTailCall ? "tail-call" : "call"} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }
  for (let f = 0; f < FLAG_COUNT; f++) {
    if ((pre.flags[f] as number) !== 0) {
      return fail(
        "ct-callee-dirty-call-site",
        insn,
        "interprocedural",
        "flag:" + (FLAG_NAMES[f] as string),
        `status flag '${FLAG_NAMES[f] as string}' holds secret taint at ${isTailCall ? "tail-call" : "call"} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }
  if (pre.stack !== null) {
    let firstDirty = -1;
    let lastDirty = -1;
    for (let d = 1; d <= pre.stack.length; d++) {
      if ((pre.stack[d - 1] as number) !== 0) {
        if (firstDirty < 0) firstDirty = d;
        lastDirty = d;
      } else if (firstDirty >= 0) {
        break;
      }
    }
    if (firstDirty >= 0) {
      return fail(
        isTailCall ? "ct-secret-stack-not-erased" : "ct-callee-dirty-call-site",
        insn,
        isTailCall ? "secret-erasure" : "interprocedural",
        "stack_depth:[" + String(firstDirty) + ".." + String(lastDirty) + "]",
        `stack/red-zone depth [${String(firstDirty)}..${String(lastDirty)}] holds secret taint at ${isTailCall ? "tail-call" : "call"} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }

  // 2. Argument classification check: secret values or secret pointees require matching callee secret scope
  const calleeSecParams = summary.secrets !== null ? summary.secrets.params : [];
  for (let i = 0; i < calleeParams.length; i++) {
    const cp = calleeParams[i] as (typeof calleeParams)[number];
    let acceptsValue = false;
    let acceptsPointee = false;
    for (let j = 0; j < calleeSecParams.length; j++) {
      const sp = calleeSecParams[j] as (typeof calleeSecParams)[number];
      if (sp.name === cp.name) {
        if (sp.scope === "value" || sp.scope === "both") acceptsValue = true;
        if (sp.scope === "pointee" || sp.scope === "both") acceptsPointee = true;
      }
    }
    const gIdx = gprIndex(cp.reg);
    if (gIdx >= 0 && (pre.gpr[gIdx] as number) !== 0 && !acceptsValue) {
      return fail(
        "ct-callee-secret-arg",
        insn,
        "interprocedural",
        `${target.rangeId}:${cp.name}`,
        `secret value in '${cp.reg}' passed to public parameter '${cp.name}' of '${target.rangeId}' at 0x${insn.offset.toString(16)}`,
      );
    }
    if ((cp.kind === "ptr" || cp.kind === "struct_ptr") && gIdx >= 0) {
      const rv = flowState.regs[gIdx];
      if (rv !== undefined && isPtr(rv)) {
        const bases = ptrBases(rv);
        let pointeeSecret = false;
        let anyStackTainted = false;
        if (pre.stack !== null) {
          for (let sb = 0; sb < pre.stack.length; sb++) {
            if ((pre.stack[sb] as number) !== 0) { anyStackTainted = true; break; }
          }
        }
        let anyRegionTainted = false;
        for (let rj = 0; rj < regionsMeta.length; rj++) {
          if ((pre.regions[rj] as number) !== 0) { anyRegionTainted = true; break; }
        }
        for (let b = 0; b < bases.length; b++) {
          const base = bases[b] as string;
          if (base === "rodata" || base.startsWith("rodata:")) continue;
          if (base === "stack" || base === "frame") {
            if (anyStackTainted) pointeeSecret = true;
            continue;
          }
          const rIdx = findRegionIndexById(regionsMeta, base);
          if (rIdx >= 0) {
            const row = aliasMatrix[rIdx] as readonly boolean[];
            for (let j = 0; j < regionsMeta.length; j++) {
              if (row[j] === true && (pre.regions[j] as number) !== 0) pointeeSecret = true;
            }
          } else if (anyRegionTainted || anyStackTainted) {
            pointeeSecret = true;
          }
        }
        if (pointeeSecret && !acceptsPointee) {
          return fail(
            "ct-callee-secret-arg",
            insn,
            "interprocedural",
            `${target.rangeId}:*${cp.name}`,
            `pointer to secret memory passed in '${cp.reg}' to public pointee parameter '${cp.name}' of '${target.rangeId}' at 0x${insn.offset.toString(16)}`,
          );
        }
      }
    }
  }
  return null;
}

function applyCalleeSummaryToState(
  pre: TaintState,
  insn: DecodedInsn,
  flowState: FlowState,
  target: CallTarget,
  validSum: CalleeSideChannelSummary,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  enforceCt: boolean,
  budget: TaintMemBudget,
  transitiveDeclassified: DeclassifiedEntry[] | null,
): StepOutcome {
  const next = cloneTaintState(pre, budget);
  if (next === null) {
    return fail("ct-analysis-budget", insn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
  }
  // Callee guarantees erasure of every clobbered GPR, vector, mask, and flag.
  for (let i = 0; i < target.contract.abi.clobbers.length; i++) {
    const cl = target.contract.abi.clobbers[i] as string;
    if (cl === "flags") {
      for (let f = 0; f < FLAG_COUNT; f++) next.flags[f] = 0;
      continue;
    }
    const gIdx = gprIndex(cl);
    if (gIdx >= 0) { next.gpr[gIdx] = 0; continue; }
    const vIdx = parseVecReg(cl);
    if (vIdx !== null) { next.vec[vIdx.vecIdx] = 0; continue; }
    const kIdx = parseKmaskReg(cl);
    if (kIdx >= 0) { next.kmask[kIdx] = 0; }
  }
  // Apply callee return classifications (both "secret" and "declassified" stay Secret in caller!).
  const calleeSecRets = validSum.secrets !== null ? validSum.secrets.returns : [];
  for (let i = 0; i < target.contract.abi.returns.length; i++) {
    const cr = target.contract.abi.returns[i] as (typeof target.contract.abi.returns)[number];
    let cls: SpecSecretClassification = "public";
    let reason: string | null = null;
    for (let j = 0; j < calleeSecRets.length; j++) {
      const sr = calleeSecRets[j] as (typeof calleeSecRets)[number];
      if (sr.name === cr.name) { cls = sr.classification; reason = sr.reason; break; }
    }
    const fIdx = flagIdxByName(cr.reg);
    if (fIdx >= 0) {
      next.flags[fIdx] = cls === "public" ? 0 : 1;
    } else {
      const gIdx = gprIndex(cr.reg);
      if (gIdx >= 0) {
        next.gpr[gIdx] = cls === "public" ? 0 : LANE_FULL64;
      }
    }
    if (enforceCt && cls === "declassified" && reason !== null && transitiveDeclassified !== null) {
      transitiveDeclassified.push({ target: `callee:${target.rangeId}:return:${cr.name}`, reason });
    }
  }
  // Propagate callee secret outputs into caller memory regions & log transitive declassifications.
  const calleeSecOuts = validSum.secrets !== null ? validSum.secrets.outputs : [];
  for (let i = 0; i < calleeSecOuts.length; i++) {
    const co = calleeSecOuts[i] as (typeof calleeSecOuts)[number];
    for (let p = 0; p < target.contract.abi.params.length; p++) {
      const cp = target.contract.abi.params[p] as (typeof target.contract.abi.params)[number];
      if (cp.name === co.ptr) {
        const gIdx = gprIndex(cp.reg);
        const rv = gIdx >= 0 ? flowState.regs[gIdx] : undefined;
        if (rv !== undefined && isPtr(rv)) {
          const bases = ptrBases(rv);
          for (let b = 0; b < bases.length; b++) {
            const rIdx = findRegionIndexById(regionsMeta, bases[b] as string);
            if (rIdx >= 0) {
              const row = aliasMatrix[rIdx] as readonly boolean[];
              for (let j = 0; j < regionsMeta.length; j++) {
                if (row[j] !== true) continue;
                const jMeta = regionsMeta[j] as RegionMeta;
                if (
                  bases.length === 1 &&
                  j === rIdx &&
                  rv.offLo === rv.offHi &&
                  co.offBytes.kind === "const" &&
                  co.lenBytes.kind === "const" &&
                  rv.offLo + co.offBytes.value >= 0 &&
                  (jMeta.fixedSpan === null || rv.offLo + co.offBytes.value + co.lenBytes.value <= jMeta.fixedSpan)
                ) {
                  const start = rv.offLo + co.offBytes.value;
                  const end = start + co.lenBytes.value;
                  const updated = regionTaintAddRange(next.regionMaps[j] as RegionTaintMap, start, end, jMeta.fixedSpan);
                  if (!chargeIntervalsBudget(budget, updated)) {
                    return fail("ct-analysis-budget", insn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
                  }
                  next.regionMaps[j] = updated;
                  next.regions[j] = 1;
                } else {
                  next.regions[j] = 1;
                  next.regionMaps[j] = UNIFORM_REGION_TAINT;
                }
              }
            }
          }
        }
      }
    }
    if (enforceCt && co.classification === "declassified" && co.reason !== null && transitiveDeclassified !== null) {
      transitiveDeclassified.push({ target: `callee:${target.rangeId}:output:${co.ptr}`, reason: co.reason });
    }
  }
  // Strong-clear memory spans independently proved zeroed by the callee (`secretErasure === "proved"`).
  // Precedent: Almeida et al. (ct-verif, USENIX Security 2016) & LLVM MemorySSA / GCC IPA-modref
  // strong-update summary transfer for verified zeroizing callees.
  const calleeErases = validSum.secrets !== null ? validSum.secrets.erase.memory : [];
  if (validSum.constantTime && validSum.secretErasure === "proved" && calleeErases.length > 0) {
    for (let i = 0; i < calleeErases.length; i++) {
      const em = calleeErases[i] as SpecSecretEraseMemory;
      if (calleeOutputsOverlapErase(calleeSecOuts, em.ptr, em.offBytes, em.lenBytes)) continue;
      let cp: (typeof target.contract.abi.params)[number] | null = null;
      for (let p = 0; p < target.contract.abi.params.length; p++) {
        const cand = target.contract.abi.params[p] as (typeof target.contract.abi.params)[number];
        if (cand.name === em.ptr) { cp = cand; break; }
      }
      if (cp === null || (cp.kind !== "ptr" && cp.kind !== "struct_ptr")) continue;
      const gIdx = gprIndex(cp.reg);
      const rv = gIdx >= 0 ? flowState.regs[gIdx] : undefined;
      if (rv === undefined || !isPtr(rv)) continue;
      const bases = ptrBases(rv);
      if (bases.length !== 1) continue;
      const rIdx = findRegionIndexById(regionsMeta, bases[0] as string);
      if (rIdx < 0) continue;
      const meta = regionsMeta[rIdx] as RegionMeta;
      if (!meta.writable) continue;
      if (hasOtherSecretAlias(next.regions, rIdx, aliasMatrix)) continue;

      if (
        rv.offLo === rv.offHi &&
        em.offBytes.kind === "const" &&
        em.lenBytes.kind === "const" &&
        em.lenBytes.value > 0
      ) {
        const start = rv.offLo + em.offBytes.value;
        const end = start + em.lenBytes.value;
        const curMap = next.regionMaps[rIdx] as RegionTaintMap;
        if (meta.fixedSpan !== null && start === 0 && end >= meta.fixedSpan) {
          next.regions[rIdx] = 0;
          next.regionMaps[rIdx] = EMPTY_REGION_TAINT;
        } else if (
          start >= 0 &&
          (meta.fixedSpan === null || end <= meta.fixedSpan) &&
          regionTaintIsDirty(curMap)
        ) {
          const updated = regionTaintSubtractRange(curMap, start, end, meta.fixedSpan);
          if (!chargeIntervalsBudget(budget, updated)) {
            return fail("ct-analysis-budget", insn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
          }
          next.regionMaps[rIdx] = updated;
          next.regions[rIdx] = regionTaintIsDirty(updated) ? 1 : 0;
        }
      } else if (
        rv.offLo === 0 &&
        rv.offHi === 0 &&
        em.offBytes.kind === "const" &&
        em.offBytes.value === 0 &&
        em.lenBytes.kind === "param" &&
        meta.spanParam !== null
      ) {
        let lpRegIdx = -1;
        for (let p = 0; p < target.contract.abi.params.length; p++) {
          const cand = target.contract.abi.params[p] as (typeof target.contract.abi.params)[number];
          if (cand.name === em.lenBytes.name && cand.kind === "int") {
            lpRegIdx = gprIndex(cand.reg);
            break;
          }
        }
        if (flowStateProvesLenCoversSpanParam(flowState, lpRegIdx, meta)) {
          next.regions[rIdx] = 0;
          next.regionMaps[rIdx] = EMPTY_REGION_TAINT;
        }
      }
    }
  }
  if (enforceCt && transitiveDeclassified !== null) {
    for (let i = 0; i < validSum.declassified.length; i++) {
      const d = validSum.declassified[i] as DeclassifiedEntry;
      transitiveDeclassified.push({ target: `callee:${target.rangeId}:${d.target}`, reason: d.reason });
    }
  }
  return { ok: true, next };
}

function stepTaintInsn(
  pre: TaintState,
  insn: DecodedInsn,
  flowState: FlowState,
  model: CtModelId,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  enforceCt: boolean,
  maxStack: number,
  budget: TaintMemBudget,
  contract: RoutineContract,
  callOpts: SideChannelCallOptions | null,
  tailCallOffsets: ReadonlySet<number>,
  expectedLatSha: string,
  expectedTransferSha: string,
  transitiveDeclassified: DeclassifiedEntry[] | null,
): StepOutcome {
  if (insn.opClass === "call") {
    const callCtx = callOpts?.callCtx ?? null;
    if (callCtx === null) {
      return fail("ct-call-unsupported", insn, "constant-time", "call", `calls inside secret-annotated routines require a verified CallContext and calleeSummaries at 0x${insn.offset.toString(16)}`);
    }
    const resolved = resolveCallTarget(insn, callCtx, "call", contract);
    if (!resolved.ok) {
      return fail("ct-callee-unverified", insn, "interprocedural", resolved.violation.code, resolved.violation.message);
    }
    const target = resolved.target;
    const entryOffset = callEntryOffset(insn, callCtx, target);
    const summary = findCalleeSummary(callOpts?.calleeSummaries, target.rangeId, entryOffset);
    const sumErr = validateCalleeSummary(insn, target, summary, entryOffset, model, expectedLatSha, expectedTransferSha);
    if (sumErr !== null) return sumErr;
    const validSum = summary as CalleeSideChannelSummary;

    if (enforceCt) {
      const siteErr = checkCallSiteAndArgs(pre, insn, flowState, target, validSum, regionsMeta, aliasMatrix, false);
      if (siteErr !== null) return siteErr;
    }

    return applyCalleeSummaryToState(
      pre,
      insn,
      flowState,
      target,
      validSum,
      regionsMeta,
      aliasMatrix,
      enforceCt,
      budget,
      transitiveDeclassified,
    );
  }

  if (insn.opClass === "jmp" && tailCallOffsets.has(insn.offset)) {
    const callCtx = callOpts?.callCtx ?? null;
    if (callCtx === null) {
      return fail("ct-call-unsupported", insn, "constant-time", "tail-call", `tail calls require a verified CallContext and calleeSummaries at 0x${insn.offset.toString(16)}`);
    }
    const resolved = resolveCallTarget(insn, callCtx, "tail-call", contract);
    if (!resolved.ok) {
      return fail("ct-callee-unverified", insn, "interprocedural", resolved.violation.code, resolved.violation.message);
    }
    const target = resolved.target;
    const entryOffset = callEntryOffset(insn, callCtx, target);
    const summary = findCalleeSummary(callOpts?.calleeSummaries, target.rangeId, entryOffset);
    const sumErr = validateCalleeSummary(insn, target, summary, entryOffset, model, expectedLatSha, expectedTransferSha);
    if (sumErr !== null) return sumErr;
    const validSum = summary as CalleeSideChannelSummary;
    if (enforceCt) {
      const siteErr = checkCallSiteAndArgs(pre, insn, flowState, target, validSum, regionsMeta, aliasMatrix, true);
      if (siteErr !== null) return siteErr;
    }
    return applyCalleeSummaryToState(
      pre,
      insn,
      flowState,
      target,
      validSum,
      regionsMeta,
      aliasMatrix,
      enforceCt,
      budget,
      transitiveDeclassified,
    );
  }

  if (insn.opClass === "jmp_indirect") {
    const jt = callOpts?.jumpTargets ?? null;
    if (jt === null || !jt.has(insn.offset)) {
      return fail("ct-indirect-branch-unsupported", insn, "constant-time", "jmp_indirect", `indirect jumps require verified jump-table targets at 0x${insn.offset.toString(16)}`);
    }
    if (enforceCt) {
      for (let i = 0; i < insn.memAccess.length; i++) {
        const m = insn.memAccess[i] as MemAccess;
        const addrErr = checkMemAddrPublic(pre, insn, m);
        if (addrErr !== null) return addrErr;
        if (readMemTaint(pre, flowState, m, regionsMeta, aliasMatrix) !== 0) {
          return fail("ct-secret-indirect-branch", insn, "constant-time", "jmp_indirect:mem", `indirect jump target loaded from secret memory at 0x${insn.offset.toString(16)}`);
        }
      }
      for (let i = 0; i < insn.readsRegs.length; i++) {
        const r = insn.readsRegs[i] as string;
        if (readGprTaint(pre, r) !== 0) {
          return fail("ct-secret-indirect-branch", insn, "constant-time", "jmp_indirect:" + r, `indirect jump target register '${r}' holds secret taint at 0x${insn.offset.toString(16)}`);
        }
      }
    }
    const next = cloneTaintState(pre, budget);
    if (next === null) {
      return fail("ct-analysis-budget", insn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
    }
    return { ok: true, next };
  }

  if (insn.segPrefix !== undefined) {
    return fail(
      "ct-unmodeled-insn",
      insn,
      "taint-transfer",
      `${insn.segPrefix}:${insn.opName}`,
      `segment-prefixed instruction '${insn.segPrefix}: ${insn.opName}' is not modeled at 0x${insn.offset.toString(16)}`,
    );
  }
  if (!isX64FormCtEligible(insn)) {
    return fail(
      "ct-unclassified-insn",
      insn,
      "isa-policy",
      insn.formKey ?? (insn.opClass + ":" + insn.opName),
      `instruction '${insn.opName}' (${insn.formKey ?? insn.opClass}) is not eligible for constant-time checking at 0x${insn.offset.toString(16)}`,
    );
  }
  const latency = lookupX64Latency(insn, model);
  if (latency === null) {
    return fail(
      "ct-unclassified-insn",
      insn,
      "latency-table",
      insn.opClass + ":" + insn.opName,
      `instruction '${insn.opName}' (${insn.opClass}) is absent from latency table '${model}' at 0x${insn.offset.toString(16)}`,
    );
  }
  const flagSpec = lookupX64FlagSpec(insn);
  if (flagSpec === null) {
    return fail(
      "ct-unmodeled-insn",
      insn,
      "taint-transfer",
      insn.opClass + ":" + insn.opName,
      `instruction '${insn.opName}' has no closed flag transfer entry at 0x${insn.offset.toString(16)}`,
    );
  }

  // Constant-time checks on branches and memory addresses
  if (enforceCt) {
    if (insn.opName === "jcc") {
      if (readFlagsMaskTaint(pre, flagSpec.readMask) !== 0) {
        return fail(
          "ct-secret-branch",
          insn,
          "constant-time",
          "cond:" + (insn.condition ?? "unknown"),
          `conditional branch at 0x${insn.offset.toString(16)} depends on secret status flags`,
        );
      }
    }
    if (insn.opName !== "lea") {
      for (let i = 0; i < insn.memAccess.length; i++) {
        const memErr = checkMemAddrPublic(pre, insn, insn.memAccess[i] as MemAccess);
        if (memErr !== null) return memErr;
      }
    }
  }

  const next = cloneTaintState(pre, budget);
  if (next === null) {
    return fail(
      "ct-analysis-budget",
      insn,
      "taint-memory",
      "bytes:" + String(budget.used),
      `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`,
    );
  }

  // Special control-flow / no-op instructions
  if (insn.opName === "nop" || insn.opName === "endbr64" || insn.opName === "jmp" || insn.opName === "jcc" || insn.opName === "ret") {
    return { ok: true, next };
  }
  if (insn.opName === "clc" || insn.opName === "stc") {
    applyFlagSpec(next, flagSpec.readMask, flagSpec.definedMask, flagSpec.undefinedMask, 0);
    return { ok: true, next };
  }

  // Stack push / pop using shared `frameAccessRange` depth mapping
  if (insn.opName === "push") {
    const reg = insn.readsRegs[0];
    if (reg === undefined && insn.immediate === null) {
      return fail("ct-unmodeled-insn", insn, "taint-transfer", "push", `push missing source register at 0x${insn.offset.toString(16)}`);
    }
    const t = reg !== undefined ? readAnyRegTaint(pre, reg) : 0;
    const newRspOffset = flowState.frame.rspOffset + 8;
    const lo = Math.max(1, newRspOffset - 7);
    const hi = Math.min(maxStack, newRspOffset);
    if (lo <= hi && (t !== 0 || next.stack !== null)) {
      const stk = ensureWritableStack(next, maxStack, budget);
      if (stk === null) {
        return fail("ct-analysis-budget", insn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
      }
      for (let d = lo; d <= hi; d++) stk[d - 1] = t;
    }
    return { ok: true, next };
  }
  if (insn.opName === "pop") {
    if (insn.dstReg === null) {
      return fail("ct-unmodeled-insn", insn, "taint-transfer", "pop", `pop missing dstReg at 0x${insn.offset.toString(16)}`);
    }
    let t = 0;
    if (pre.stack !== null) {
      const oldRspOffset = flowState.frame.rspOffset;
      for (let d = oldRspOffset - 7; d <= oldRspOffset; d++) {
        if (d >= 1 && d <= pre.stack.length && (pre.stack[d - 1] as number) !== 0) {
          t = 1;
          break;
        }
      }
    }
    writeGprTaint(next, insn.dstReg, t);
    return { ok: true, next };
  }

  // xchg reg, reg or xchg [mem], reg
  if (insn.opName === "xchg") {
    if (insn.memAccess.length > 0) {
      const m = insn.memAccess[0] as MemAccess;
      const regName = insn.srcReg ?? insn.dstReg;
      if (regName === null) {
        return fail("ct-unmodeled-insn", insn, "taint-transfer", "xchg-mem", `memory xchg missing register operand at 0x${insn.offset.toString(16)}`);
      }
      const tMem = readMemTaint(pre, flowState, m, regionsMeta, aliasMatrix);
      const tReg = readGprTaint(pre, regName);
      if (enforceCt && (tMem !== 0 || tReg !== 0)) {
        return fail("ct-secret-var-latency", insn, "constant-time", "xchg-mem", `memory xchg on secret operand at 0x${insn.offset.toString(16)}`);
      }
      writeGprTaint(next, regName, tMem);
      writeMemTaint(next, flowState, m, tReg, regionsMeta, aliasMatrix, maxStack, budget);
      if (budget.exceeded) {
        return fail("ct-analysis-budget", insn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
      }
      return { ok: true, next };
    }
    if (insn.dstReg !== null && insn.srcReg !== null) {
      const ta = readGprTaint(pre, insn.dstReg);
      const tb = readGprTaint(pre, insn.srcReg);
      writeGprTaint(next, insn.dstReg, tb);
      writeGprTaint(next, insn.srcReg, ta);
      return { ok: true, next };
    }
    return fail("ct-unmodeled-insn", insn, "taint-transfer", "xchg", `unmodeled xchg at 0x${insn.offset.toString(16)}`);
  }

  // Implicit-operand instructions (mul, 1-op imul, div, idiv, cdq, cqo, vzeroupper)
  const implicit = lookupX64ImplicitSpec(insn);
  if (implicit !== null) {
    if (implicit.clearsUpperVec0To15) {
      for (let i = 0; i < 16; i++) {
        next.vec[i] = (next.vec[i] as number) & VEC_LANE_128;
      }
      return { ok: true, next };
    }
    let tIn = 0;
    for (let i = 0; i < implicit.implicitReads.length; i++) {
      const ir = implicit.implicitReads[i] as (typeof implicit.implicitReads)[number];
      const idx = gprIndex(ir.reg);
      if (idx >= 0 && ((pre.gpr[idx] as number) & ir.lanes) !== 0) {
        tIn = 1;
      }
    }
    if (implicit.readsExplicitRm) {
      if (insn.memAccess.length > 0) {
        tIn |= readMemTaint(pre, flowState, insn.memAccess[0] as MemAccess, regionsMeta, aliasMatrix);
      } else if (insn.srcReg !== null) {
        tIn |= readGprTaint(pre, insn.srcReg);
      } else {
        // Explicit rm register sits in readsRegs
        for (let i = 0; i < insn.readsRegs.length; i++) {
          const r = insn.readsRegs[i] as string;
          // Exclude implicit rax/rdx already read at exact width above if another reg is present
          if (r !== "rax" && r !== "rdx") {
            tIn |= readGprTaint(pre, r);
          } else {
            // Check exact subregister width when rm is rax or rdx
            const idx = gprIndex(r);
            const mask = insn.opWidth === 8 ? LANE_LOW8 : insn.opWidth === 16 ? LANE_LOW16 : insn.opWidth === 32 ? LANE_LOW32 : LANE_FULL64;
            if (idx >= 0 && ((pre.gpr[idx] as number) & mask) !== 0) tIn = 1;
          }
        }
      }
    }
    if (enforceCt && latency === "variable" && tIn !== 0) {
      return fail(
        "ct-secret-var-latency",
        insn,
        "constant-time",
        insn.opName,
        `variable-latency instruction '${insn.opName}' receives secret operand at 0x${insn.offset.toString(16)}`,
      );
    }
    for (let i = 0; i < implicit.implicitWrites.length; i++) {
      const iw = implicit.implicitWrites[i] as (typeof implicit.implicitWrites)[number];
      const idx = gprIndex(iw.reg);
      if (idx >= 0) {
        let cur = next.gpr[idx] as number;
        if (tIn !== 0) cur |= iw.lanes;
        else cur &= ~iw.lanes;
        if (iw.clearsUpper32) cur &= ~0x8;
        next.gpr[idx] = cur & 0xf;
      }
    }
    applyFlagSpec(next, flagSpec.readMask, flagSpec.definedMask, flagSpec.undefinedMask, tIn);
    return { ok: true, next };
  }

  // Exact bit-slice self-clearing check
  if (isExactSelfClear(insn)) {
    if (insn.dstReg !== null) {
      if (parseSubReg(insn.dstReg) !== null) {
        writeGprTaint(next, insn.dstReg, 0);
      } else if (parseVecReg(insn.dstReg) !== null) {
        writeVecTaint(next, insn.dstReg, 0, isVexOrEvexClass(insn.opClass), false);
      } else {
        const kr = parseKmaskReg(insn.dstReg);
        if (kr >= 0) next.kmask[kr] = 0;
      }
    }
    applyFlagSpec(next, flagSpec.readMask, flagSpec.definedMask, flagSpec.undefinedMask, 0);
    return { ok: true, next };
  }

  // Check fixed_public_ctrl (cl shift/rotate, bmi bextr/bzhi, sse_shift reg/mem count)
  if (enforceCt && latency === "fixed_public_ctrl") {
    if (insn.opClass === "shift" || insn.opClass === "rotate") {
      if (readGprTaint(pre, "cl") !== 0) {
        return fail(
          "ct-secret-var-latency",
          insn,
          "constant-time",
          insn.opName + ":cl",
          `variable-count '${insn.opName}' uses secret shift count in cl at 0x${insn.offset.toString(16)}`,
        );
      }
    } else if (insn.opClass === "bmi") {
      // Control operand from decoder `ctrlReg` (fallback: readsRegs[0])
      const ctrl = insn.ctrlReg ?? (insn.readsRegs.length > 0 ? (insn.readsRegs[0] as string) : null);
      if (ctrl === null || readGprTaint(pre, ctrl) !== 0) {
        return fail(
          "ct-secret-var-latency",
          insn,
          "constant-time",
          insn.opName + ":ctrl",
          `BMI instruction '${insn.opName}' uses secret control operand at 0x${insn.offset.toString(16)}`,
        );
      }
    } else if (insn.opClass === "sse_shift") {
      let countTaint = 0;
      if (insn.srcReg !== null) {
        countTaint |= readAnyRegTaint(pre, insn.srcReg);
      }
      if (insn.srcReg2 !== null) {
        countTaint |= readAnyRegTaint(pre, insn.srcReg2);
      }
      if (insn.memAccess.length > 0) {
        countTaint |= readMemTaint(pre, flowState, insn.memAccess[0] as MemAccess, regionsMeta, aliasMatrix);
      }
      if (countTaint !== 0) {
        return fail(
          "ct-secret-var-latency",
          insn,
          "constant-time",
          insn.opName + ":count",
          `vector shift '${insn.opName}' uses secret shift count at 0x${insn.offset.toString(16)}`,
        );
      }
    } else if (insn.opClass === "avx_shift" || insn.opClass === "evex_shift") {
      if (insn.memAccess.length > 0) {
        for (let i = 0; i < insn.memAccess.length; i++) {
          const m = insn.memAccess[i] as MemAccess;
          if (readMemTaint(pre, flowState, m, regionsMeta, aliasMatrix) !== 0) {
            return fail(
              "ct-secret-var-latency",
              insn,
              "constant-time",
              insn.opName + ":count:mem",
              `vector shift '${insn.opName}' uses secret memory count operand at 0x${insn.offset.toString(16)}`,
            );
          }
        }
      } else {
        const cntVec = insn.srcReg2 ?? (insn.readsRegs.length >= 2 ? (insn.readsRegs[1] as string) : null);
        if (cntVec === null || readAnyRegTaint(pre, cntVec) !== 0) {
          return fail(
            "ct-secret-var-latency",
            insn,
            "constant-time",
            insn.opName + ":count",
            `vector shift '${insn.opName}' uses secret count vector at 0x${insn.offset.toString(16)}`,
          );
        }
      }
    } else {
      return fail(
        "ct-secret-var-latency",
        insn,
        "constant-time",
        insn.opName + ":ctrl",
        `instruction '${insn.opName}' requires an explicit public control operand check at 0x${insn.offset.toString(16)}`,
      );
    }
  }

  // General dataflow input taint
  let tIn = readFlagsMaskTaint(pre, flagSpec.readMask);

  if (insn.opName === "lea") {
    if (insn.memAccess.length > 0) {
      const m = insn.memAccess[0] as MemAccess;
      if (m.base !== null) tIn |= readGprTaint(pre, m.base);
      if (m.index !== null) tIn |= readGprTaint(pre, m.index);
    }
  } else {
    // Explicit register inputs
    if (insn.opName === "mov" || insn.opName === "movzx" || insn.opName === "movsx") {
      if (insn.memAccess.length > 0) {
        const m = insn.memAccess[0] as MemAccess;
        if (m.kind === "read" || m.kind === "readwrite") {
          tIn |= readMemTaint(pre, flowState, m, regionsMeta, aliasMatrix);
        } else if (insn.srcReg !== null) {
          tIn |= readAnyRegTaint(pre, insn.srcReg);
        }
      } else if (insn.srcReg !== null) {
        tIn |= readAnyRegTaint(pre, insn.srcReg);
      }
    } else if (insn.opName === "setcc") {
      // Input is condition flags only (already included in tIn)
    } else if (insn.opName === "cmovcc") {
      if (insn.dstReg !== null) tIn |= readAnyRegTaint(pre, insn.dstReg);
      if (insn.srcReg !== null) tIn |= readAnyRegTaint(pre, insn.srcReg);
      if (insn.memAccess.length > 0) {
        tIn |= readMemTaint(pre, flowState, insn.memAccess[0] as MemAccess, regionsMeta, aliasMatrix);
      }
    } else {
      // Read memory source if present
      for (let i = 0; i < insn.memAccess.length; i++) {
        const m = insn.memAccess[i] as MemAccess;
        if (m.kind === "read" || m.kind === "readwrite") {
          tIn |= readMemTaint(pre, flowState, m, regionsMeta, aliasMatrix);
        }
      }
      // Read explicit register operands at their exact subregister width
      const hasExplicitRegSpec = insn.dstReg !== null || insn.srcReg !== null || insn.srcReg2 !== null;
      const is2OpRmRead =
        insn.opName === "add" || insn.opName === "sub" || insn.opName === "adc" ||
        insn.opName === "sbb" || insn.opName === "adcx" || insn.opName === "adox" ||
        insn.opName === "and" ||
        insn.opName === "or" || insn.opName === "xor" || insn.opName === "cmp" ||
        insn.opName === "test" || insn.opName === "inc" || insn.opName === "dec" ||
        insn.opName === "neg" || insn.opName === "not" || insn.opName === "bswap" || insn.opName === "crc32" ||
        insn.opName === "bt" || insn.opName === "bts" || insn.opName === "btr" ||
        insn.opName === "btc" || insn.opName === "shl" ||
        insn.opName === "shr" || insn.opName === "sar" || insn.opName === "rol" ||
        insn.opName === "ror" || insn.opName === "rcl" || insn.opName === "rcr" ||
        insn.opName === "bsf" || insn.opName === "bsr" ||
        (insn.opName === "imul" && insn.immediate === null) ||
        ((insn.opClass.startsWith("sse_") || insn.opClass === "crypto") &&
          insn.dstReg !== null &&
          insn.readsRegs.indexOf(insn.dstReg) >= 0);

      if (hasExplicitRegSpec) {
        if (insn.srcReg !== null) tIn |= readAnyRegTaint(pre, insn.srcReg);
        if (insn.srcReg2 !== null) tIn |= readAnyRegTaint(pre, insn.srcReg2);
        if (insn.dstReg !== null && is2OpRmRead && insn.memAccess.length === 0) {
          tIn |= readAnyRegTaint(pre, insn.dstReg);
        } else if (insn.dstReg !== null && is2OpRmRead && insn.memAccess.length > 0 && (insn.memAccess[0] as MemAccess).kind === "read") {
          tIn |= readAnyRegTaint(pre, insn.dstReg);
        }
        // Check any additional register in readsRegs not already covered:
        // - cl on variable-count shift/rotate
        // - vvvv on bmi
        // - opmask (k1..k7) and read-before-write vector/mask inputs on EVEX / kmask forms
        //   (e.g. compare-to-mask `vpcmpeqb k1{k2}, ...`, masked `vpshufb zmm1{k2}, ...`, `kortest* k1, k2`)
        if ((insn.opClass === "shift" || insn.opClass === "rotate") && insn.shiftCountKind === "reg") {
          tIn |= readGprTaint(pre, "cl");
        } else if (insn.opClass === "bmi") {
          for (let i = 0; i < insn.readsRegs.length; i++) {
            tIn |= readAnyRegTaint(pre, insn.readsRegs[i] as string);
          }
        }
        for (let i = 0; i < insn.readsRegs.length; i++) {
          const rr = insn.readsRegs[i] as string;
          if (parseKmaskReg(rr) >= 0 || parseVecReg(rr) !== null) {
            tIn |= readAnyRegTaint(pre, rr);
          }
        }
      } else {
        for (let i = 0; i < insn.readsRegs.length; i++) {
          tIn |= readAnyRegTaint(pre, insn.readsRegs[i] as string);
        }
      }
    }
  }

  if (enforceCt && latency === "variable" && tIn !== 0) {
    return fail(
      "ct-secret-var-latency",
      insn,
      "constant-time",
      insn.opName,
      `variable-latency instruction '${insn.opName}' receives secret operand at 0x${insn.offset.toString(16)}`,
    );
  }

  // Write destination register or memory
  if (
    insn.opName !== "cmp" &&
    insn.opName !== "test" &&
    insn.opName !== "bt" &&
    insn.opName !== "ucomiss" &&
    insn.opName !== "comiss" &&
    insn.opName !== "ucomisd" &&
    insn.opName !== "comisd" &&
    insn.opName !== "vucomiss" &&
    insn.opName !== "vcomiss" &&
    insn.opName !== "vucomisd" &&
    insn.opName !== "vcomisd" &&
    !insn.opName.startsWith("kortest")
  ) {
    if (insn.dstReg !== null) {
      if (parseSubReg(insn.dstReg) !== null) {
        writeGprTaint(next, insn.dstReg, tIn);
      } else if (parseVecReg(insn.dstReg) !== null) {
        writeVecTaint(next, insn.dstReg, tIn, isVexOrEvexClass(insn.opClass), isPartialLane0VectorWrite(insn));
      } else {
        const kr = parseKmaskReg(insn.dstReg);
        if (kr >= 0) {
          next.kmask[kr] = tIn;
        } else {
          return fail("ct-unmodeled-insn", insn, "taint-transfer", insn.dstReg, `unmodeled destination register '${insn.dstReg}' at 0x${insn.offset.toString(16)}`);
        }
      }
    }
    if (insn.opName === "mulx" && insn.ctrlReg !== undefined && insn.ctrlReg !== null && insn.ctrlReg !== insn.dstReg) {
      writeGprTaint(next, insn.ctrlReg, tIn);
    }
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const wr = insn.writesRegs[i] as string;
      const wkr = parseKmaskReg(wr);
      if (wkr >= 0) next.kmask[wkr] = tIn;
    }
    let hasOpmaskRead = false;
    for (let i = 0; i < insn.readsRegs.length; i++) {
      if (parseKmaskReg(insn.readsRegs[i] as string) >= 0) {
        hasOpmaskRead = true;
        break;
      }
    }
    for (let i = 0; i < insn.memAccess.length; i++) {
      const m = insn.memAccess[i] as MemAccess;
      if (m.kind === "write" || m.kind === "readwrite") {
        // Masked EVEX stores write only selected lanes, so a public masked store must not strong-clear memory.
        if (tIn !== 0 || !hasOpmaskRead) {
          writeMemTaint(next, flowState, m, tIn, regionsMeta, aliasMatrix, maxStack, budget);
          if (budget.exceeded) {
            return fail("ct-analysis-budget", insn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
          }
        }
      }
    }
  }

  applyFlagSpec(next, flagSpec.readMask, flagSpec.definedMask, flagSpec.undefinedMask, tIn);
  return { ok: true, next };
}

function lookupReturnClassification(
  secrets: SpecSecrets,
  name: string,
): { classification: SpecSecretClassification; reason: string | null } {
  for (let i = 0; i < secrets.returns.length; i++) {
    const r = secrets.returns[i] as (typeof secrets.returns)[number];
    if (r.name === name) return { classification: r.classification, reason: r.reason };
  }
  return { classification: "public", reason: null };
}

function resolveReturnLoc(ret: SpecResult, hints: ProofHints | null): string {
  if (hints !== null) {
    for (let i = 0; i < hints.retBindings.length; i++) {
      const b = hints.retBindings[i] as (typeof hints.retBindings)[number];
      if (b.result === ret.name) return b.loc;
    }
  }
  if (ret.abiReg !== undefined) return ret.abiReg;
  return "rax";
}

function sortReturnLanes(sort: SpecResult["sort"]): number {
  if (sort === "u8") return LANE_LOW8;
  if (sort === "u32") return LANE_LOW32;
  return LANE_FULL64;
}

type ByteInterval = { start: number; end: number };

function byteSpanCoversFullParam(
  meta: RegionMeta,
  outputs: readonly SpecSecretOutput[],
  erases: readonly SpecSecretEraseMemory[],
): boolean {
  if (meta.fixedSpan !== null) {
    if (meta.fixedSpan === 0) return true;
    const intervals: ByteInterval[] = [];
    for (let i = 0; i < outputs.length; i++) {
      const o = outputs[i] as SpecSecretOutput;
      if (o.ptr === meta.paramName && o.offBytes.kind === "const" && o.lenBytes.kind === "const") {
        const start = o.offBytes.value;
        const rawEnd = start + o.lenBytes.value;
        const end = rawEnd < meta.fixedSpan ? rawEnd : meta.fixedSpan;
        if (start < end) intervals.push({ start, end });
      }
    }
    for (let i = 0; i < erases.length; i++) {
      const e = erases[i] as SpecSecretEraseMemory;
      if (e.ptr === meta.paramName && e.offBytes.kind === "const" && e.lenBytes.kind === "const") {
        const start = e.offBytes.value;
        const rawEnd = start + e.lenBytes.value;
        const end = rawEnd < meta.fixedSpan ? rawEnd : meta.fixedSpan;
        if (start < end) intervals.push({ start, end });
      }
    }
    if (intervals.length === 0) return false;
    for (let i = 1; i < intervals.length; i++) {
      const cur = intervals[i] as ByteInterval;
      let j = i - 1;
      while (j >= 0 && (intervals[j] as ByteInterval).start > cur.start) {
        intervals[j + 1] = intervals[j] as ByteInterval;
        j -= 1;
      }
      intervals[j + 1] = cur;
    }
    let reach = 0;
    for (let i = 0; i < intervals.length; i++) {
      const iv = intervals[i] as ByteInterval;
      if (iv.start > reach) return false;
      if (iv.end > reach) reach = iv.end;
      if (reach >= meta.fixedSpan) return true;
    }
    return reach >= meta.fixedSpan;
  }
  // Variable-length span: require a single full-span cover `[0, spanParam)` in outputs or erase.memory.
  if (meta.spanParam === null) return false;
  for (let i = 0; i < outputs.length; i++) {
    const o = outputs[i] as SpecSecretOutput;
    if (
      o.ptr === meta.paramName &&
      o.offBytes.kind === "const" && o.offBytes.value === 0 &&
      o.lenBytes.kind === "param" && o.lenBytes.name === meta.spanParam
    ) {
      return true;
    }
  }
  for (let i = 0; i < erases.length; i++) {
    const e = erases[i] as SpecSecretEraseMemory;
    if (
      e.ptr === meta.paramName &&
      e.offBytes.kind === "const" && e.offBytes.value === 0 &&
      e.lenBytes.kind === "param" && e.lenBytes.name === meta.spanParam
    ) {
      return true;
    }
  }
  return false;
}

function formatLaneRange(mask: number): string {
  const parts: string[] = [];
  if ((mask & 0x1) !== 0) parts.push("0..7");
  if ((mask & 0x2) !== 0) parts.push("8..15");
  if ((mask & 0x4) !== 0) parts.push("16..31");
  if ((mask & 0x8) !== 0) parts.push("32..63");
  return "bits[" + parts.join(",") + "]";
}

function formatVecLaneRange(mask: number): string {
  const parts: string[] = [];
  if ((mask & 0x1) !== 0) parts.push("0..127");
  if ((mask & 0x2) !== 0) parts.push("128..255");
  if ((mask & 0x4) !== 0) parts.push("256..511");
  return "bits[" + parts.join(",") + "]";
}

export function verifySideChannelX64(
  insns: readonly DecodedInsn[],
  flowStates: readonly FlowState[],
  spec: RoutineSpec,
  contract: RoutineContract,
  hints: ProofHints | null,
  profile: LeafProfile,
  model: CtModelId = "x86_64-doitm-v1",
  maxMemoryBytes: number = MAX_TAINT_MEMORY_BYTES,
  callOpts: SideChannelCallOptions | null = null,
): SideChannelResult {
  const secrets = spec.secrets ?? null;
  if (secrets === null) {
    return fail("prove-no-secrets-declared", null, "spec", "secrets", "spec.json has no secrets block");
  }
  if (insns.length === 0 || flowStates.length !== insns.length) {
    return fail("ct-unmodeled-insn", null, "entry-binding", "empty", "missing verified instructions or flow states");
  }

  const entryFlow = flowStates[0] as FlowState;
  const profileMaxStack = profile.maxFrameBytes + profile.redZoneBytes;
  let observedMaxStack = profile.redZoneBytes;
  for (let i = 0; i < flowStates.length; i++) {
    const d = (flowStates[i] as FlowState).frame.frameAlloc + profile.redZoneBytes;
    if (d > observedMaxStack) observedMaxStack = d;
  }
  const maxStack = observedMaxStack < profileMaxStack ? observedMaxStack : profileMaxStack;
  const budget: TaintMemBudget = { used: 0, limit: maxMemoryBytes, exceeded: false };

  // Map every pointer parameter to its exact unique FlowState region base from entryFlow.
  const regionsMeta: RegionMeta[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind !== "ptr") continue;
    if (p.abiReg === undefined) {
      return fail("ct-unmapped-secret-region", null, "entry-binding", p.name, `pointer parameter '${p.name}' has no contract ABI register`);
    }
    const gIdx = gprIndex(p.abiReg);
    const rv = gIdx >= 0 ? entryFlow.regs[gIdx] : undefined;
    if (rv === undefined || !isPtr(rv)) {
      return fail("ct-unmapped-secret-region", null, "entry-binding", p.name, `pointer parameter '${p.name}' (${p.abiReg}) has no entry pointer region in FlowState`);
    }
    const spanInfo = resolveCanonicalRegionSpan(p);
    let spanParamRegIdx = -1;
    if (spanInfo.spanParam !== null) {
      for (let j = 0; j < spec.params.length; j++) {
        const sp = spec.params[j] as SpecParam;
        if (sp.name === spanInfo.spanParam && sp.kind === "int" && sp.abiReg !== undefined) {
          spanParamRegIdx = gprIndex(sp.abiReg);
          break;
        }
      }
    }
    regionsMeta.push({
      regionId: rv.base,
      paramName: p.name,
      writable: p.access !== "read",
      fixedSpan: spanInfo.fixedSpan,
      spanParam: spanInfo.spanParam,
      spanParamRegIdx,
    });
  }

  // Build symmetric aliasing matrix strictly from contract.memory.disjoint_pairs (imported into spec.disjointPairs).
  const aliasMatrix: boolean[][] = [];
  for (let i = 0; i < regionsMeta.length; i++) {
    const row: boolean[] = [];
    const a = (regionsMeta[i] as RegionMeta).paramName;
    for (let j = 0; j < regionsMeta.length; j++) {
      const b = (regionsMeta[j] as RegionMeta).paramName;
      row.push(i === j || !isDisjointPair(spec.disjointPairs, a, b));
    }
    aliasMatrix.push(row);
  }

  // Initialize entry taint state (lazy COW buffers; uniform secret pointee needs no byte buffer!)
  const entryTaint = allocTaintState(regionsMeta, budget);
  if (entryTaint === null) {
    return fail("ct-analysis-budget", insns[0] as DecodedInsn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
  }
  for (let i = 0; i < secrets.params.length; i++) {
    const sp = secrets.params[i] as (typeof secrets.params)[number];
    let param: SpecParam | null = null;
    for (let j = 0; j < spec.params.length; j++) {
      if ((spec.params[j] as SpecParam).name === sp.name) {
        param = spec.params[j] as SpecParam;
        break;
      }
    }
    if (param === null || param.abiReg === undefined) {
      return fail("ct-unmapped-secret-region", null, "entry-binding", sp.name, `secret parameter '${sp.name}' has no contract ABI register`);
    }
    if (sp.scope === "value" || sp.scope === "both") {
      const gIdx = gprIndex(param.abiReg);
      if (gIdx < 0) {
        return fail("ct-unmapped-secret-region", null, "entry-binding", sp.name, `secret parameter '${sp.name}' register '${param.abiReg}' is not an x86-64 GPR`);
      }
      // Conservative default: mark full 64-bit entry register Secret.
      entryTaint.gpr[gIdx] = LANE_FULL64;
    }
    if (sp.scope === "pointee" || sp.scope === "both") {
      const rIdx = findRegionIndexByParam(regionsMeta, sp.name);
      if (rIdx < 0) {
        return fail("ct-unmapped-secret-region", null, "entry-binding", sp.name, `secret pointee parameter '${sp.name}' has no entry region in FlowState`);
      }
      // Propagate initial secret pointee taint to every region allowed to alias it at entry.
      const row = aliasMatrix[rIdx] as readonly boolean[];
      for (let j = 0; j < regionsMeta.length; j++) {
        if (row[j] !== true) continue;
        entryTaint.regions[j] = 1;
        entryTaint.regionMaps[j] = UNIFORM_REGION_TAINT;
      }
    }
  }

  // Build CFG and RPO order (including tail-call offsets and verified jump-table targets when supplied)
  const indexOf = new Map<number, number>();
  let byteLength = 0;
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i] as DecodedInsn;
    indexOf.set(ins.offset, i);
    const end = ins.offset + ins.length;
    if (end > byteLength) byteLength = end;
  }
  const tailCallOffsets = new Set<number>();
  if (callOpts !== null && callOpts.callCtx !== undefined && callOpts.callCtx !== null) {
    for (let i = 0; i < insns.length; i++) {
      const ins = insns[i] as DecodedInsn;
      if (ins.opClass === "jmp" && ins.branchTarget !== null && (ins.branchTarget < 0 || ins.branchTarget >= byteLength)) {
        tailCallOffsets.add(ins.offset);
      }
    }
  }
  let cfgJumpTargets: Map<number, number[]> | null = null;
  if (callOpts !== null && callOpts.jumpTargets !== undefined && callOpts.jumpTargets !== null) {
    cfgJumpTargets = new Map<number, number[]>();
    for (const [srcOff, dstOffs] of callOpts.jumpTargets.entries()) {
      const srcIdx = indexOf.get(srcOff);
      if (srcIdx === undefined) continue;
      const dstIndices: number[] = [];
      for (let d = 0; d < dstOffs.length; d++) {
        const dstIdx = indexOf.get(dstOffs[d] as number);
        if (dstIdx !== undefined) dstIndices.push(dstIdx);
      }
      cfgJumpTargets.set(srcIdx, dstIndices);
    }
  }
  const cfgRes = buildCfg(
    insns,
    indexOf,
    byteLength,
    tailCallOffsets.size > 0 ? tailCallOffsets : null,
    cfgJumpTargets,
  );
  if (!cfgRes.ok) {
    const code = cfgRes.violation.code === "unproven-indirect-jump" ? "ct-indirect-branch-unsupported" : "ct-unmodeled-insn";
    return fail(code, insns[0] as DecodedInsn, "cfg", cfgRes.violation.code, cfgRes.violation.message);
  }
  const cfg = cfgRes.cfg;
  const { reachable, rpo } = computeRpo(cfg.succ, insns.length);
  const expectedLatSha = latencyTableSha256(model);
  const expectedTransferSha = transferTablesSha256();

  // Lazy per-instruction taint states: allocate only for reached instructions on demand!
  const inStates: (TaintState | null)[] = new Array<TaintState | null>(insns.length);
  for (let i = 0; i < insns.length; i++) inStates[i] = null;
  inStates[0] = entryTaint;

  const maxSteps = Math.min(1_000_000, Math.max(4096, insns.length * MAX_RPO_PASSES));
  let totalSteps = 0;
  let converged = false;

  for (let pass = 0; pass < MAX_RPO_PASSES; pass++) {
    let changed = false;
    for (let ri = 0; ri < rpo.length; ri++) {
      const idx = rpo[ri] as number;
      const stIn = inStates[idx] ?? null;
      if (stIn === null) continue;
      totalSteps += 1;
      if (totalSteps > maxSteps) {
        return fail(
          "ct-analysis-budget",
          insns[idx] as DecodedInsn,
          "taint-fixpoint",
          "steps:" + String(totalSteps),
          `side-channel taint fixpoint exceeded step budget (${String(maxSteps)})`,
        );
      }
      const stepRes = stepTaintInsn(
        stIn,
        insns[idx] as DecodedInsn,
        flowStates[idx] as FlowState,
        model,
        regionsMeta,
        aliasMatrix,
        false,
        maxStack,
        budget,
        contract,
        callOpts,
        tailCallOffsets,
        expectedLatSha,
        expectedTransferSha,
        null,
      );
      if (!stepRes.ok) return stepRes;
      const succs = cfg.succ[idx] as readonly number[];
      for (let s = 0; s < succs.length; s++) {
        const succ = succs[s] as number;
        const succState = inStates[succ] ?? null;
        if (succState === null) {
          const cloned = cloneTaintState(stepRes.next, budget);
          if (cloned === null) {
            return fail("ct-analysis-budget", insns[idx] as DecodedInsn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
          }
          inStates[succ] = cloned;
          changed = true;
        } else {
          const joined = joinTaintInto(succState, stepRes.next, regionsMeta, budget);
          if (budget.exceeded) {
            return fail("ct-analysis-budget", insns[idx] as DecodedInsn, "taint-memory", "bytes:" + String(budget.used), `side-channel taint analysis exceeded memory budget (${String(budget.limit)} bytes)`);
          }
          if (joined) changed = true;
        }
      }
    }
    if (!changed) {
      converged = true;
      break;
    }
  }

  if (!converged) {
    return fail(
      "ct-analysis-budget",
      insns[0] as DecodedInsn,
      "taint-fixpoint",
      "passes:" + String(MAX_RPO_PASSES),
      `side-channel taint fixpoint did not converge within ${String(MAX_RPO_PASSES)} RPO passes`,
    );
  }

  // Final deterministic pass in ascending offset order: enforce all constant-time obligations and return-site erasure.
  let maxErasedStackDepth = 0;
  const tier2Obligations: Tier2EraseObligation[] = [];
  for (let i = 0; i < secrets.erase.memory.length; i++) {
    const em = secrets.erase.memory[i] as SpecSecretEraseMemory;
    tier2Obligations.push({ ptr: em.ptr, offBytes: em.offBytes, lenBytes: em.lenBytes });
  }

  const declassified: DeclassifiedEntry[] = [];
  for (let i = 0; i < secrets.returns.length; i++) {
    const sr = secrets.returns[i] as (typeof secrets.returns)[number];
    if (sr.classification === "declassified" && sr.reason !== null) {
      declassified.push({ target: "return:" + sr.name, reason: sr.reason });
    }
  }
  for (let i = 0; i < secrets.outputs.length; i++) {
    const so = secrets.outputs[i] as SpecSecretOutput;
    if (so.classification === "declassified" && so.reason !== null) {
      declassified.push({ target: "output:" + so.ptr, reason: so.reason });
    }
  }

  const preservedFlags = contract.abi.preserves.indexOf("flags") >= 0;

  for (let idx = 0; idx < insns.length; idx++) {
    if (!reachable[idx]) continue;
    const stIn = inStates[idx] ?? null;
    if (stIn === null) continue;
    const insn = insns[idx] as DecodedInsn;
    const fState = flowStates[idx] as FlowState;

    const checked = stepTaintInsn(
      stIn,
      insn,
      fState,
      model,
      regionsMeta,
      aliasMatrix,
      true,
      maxStack,
      budget,
      contract,
      callOpts,
      tailCallOffsets,
      expectedLatSha,
      expectedTransferSha,
      declassified,
    );
    if (!checked.ok) return checked;

    if (fState.frame.frameAlloc > maxErasedStackDepth) {
      maxErasedStackDepth = fState.frame.frameAlloc;
    }

    const isTailExit = insn.opClass === "jmp" && tailCallOffsets.has(insn.offset);
    if (insn.opName === "ret" || isTailExit) {
      const exitState = isTailExit ? checked.next : stIn;
      const exitKind = isTailExit ? "tail-call" : "ret";
      // 1. Check declared returns and collect allowed return locations
      const allowedRetGprLanes = new Uint8Array(GPR_COUNT);
      const allowedRetFlags = new Uint8Array(FLAG_COUNT);

      for (let r = 0; r < spec.returns.length; r++) {
        const ret = spec.returns[r] as SpecResult;
        const loc = resolveReturnLoc(ret, hints);
        const cls = lookupReturnClassification(secrets, ret.name).classification;

        const fIdx = flagIdxByName(loc);
        if (fIdx >= 0) {
          if (cls === "public") {
            if ((exitState.flags[fIdx] as number) !== 0) {
              return fail(
                "ct-secret-return-leak",
                insn,
                "secret-erasure",
                "flag:" + loc,
                `public return '${ret.name}' in flag '${loc}' holds secret taint at ${exitKind} (0x${insn.offset.toString(16)})`,
              );
            }
          } else {
            allowedRetFlags[fIdx] = 1;
          }
          continue;
        }

        const base = canonicalX64RegBase(loc);
        const gIdx = base !== null ? gprIndex(base) : -1;
        if (gIdx < 0) {
          return fail("ct-unmodeled-insn", insn, "secret-erasure", loc, `return '${ret.name}' binds to unsupported location '${loc}'`);
        }
        const retLanes = sortReturnLanes(ret.sort);
        if (cls === "public") {
          if (((exitState.gpr[gIdx] as number) & retLanes) !== 0) {
            return fail(
              "ct-secret-return-leak",
              insn,
              "secret-erasure",
              "reg:" + (REG64[gIdx] as string),
              `public return '${ret.name}' in '${loc}' holds secret taint at ${exitKind} (0x${insn.offset.toString(16)})`,
            );
          }
        } else {
          allowedRetGprLanes[gIdx] = (allowedRetGprLanes[gIdx] as number) | retLanes;
        }
      }

      // 2. Check all 16 GPRs (exempting untouched caller-owned preserved registers and allowed return lanes)
      for (let g = 0; g < GPR_COUNT; g++) {
        const regName = REG64[g] as string;
        const isCallerOwnedPreserved =
          contract.abi.preserves.indexOf(regName) >= 0 && fState.written[g] === false;
        if (isCallerOwnedPreserved) continue;
        const disallowed = (exitState.gpr[g] as number) & (~(allowedRetGprLanes[g] as number) & 0xf);
        if (disallowed !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            insn,
            "secret-erasure",
            regName + ":" + formatLaneRange(disallowed),
            `register '${regName}' retains secret taint in ${formatLaneRange(disallowed)} at ${exitKind} (0x${insn.offset.toString(16)})`,
          );
        }
      }

      // 3. Check all 32 vector registers and all 8 mask registers
      for (let v = 0; v < VEC_COUNT; v++) {
        const vm = exitState.vec[v] as number;
        if (vm !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            insn,
            "secret-erasure",
            "zmm" + String(v) + ":" + formatVecLaneRange(vm),
            `vector register 'zmm${String(v)}' retains secret taint in ${formatVecLaneRange(vm)} at ${exitKind} (0x${insn.offset.toString(16)})`,
          );
        }
      }
      for (let k = 0; k < KMASK_COUNT; k++) {
        if ((exitState.kmask[k] as number) !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            insn,
            "secret-erasure",
            "k" + String(k),
            `mask register 'k${String(k)}' retains secret taint at ${exitKind} (0x${insn.offset.toString(16)})`,
          );
        }
      }

      // 4. Check all 6 status flags
      if (!preservedFlags) {
        const dirtyFlags: string[] = [];
        for (let f = 0; f < FLAG_COUNT; f++) {
          if ((allowedRetFlags[f] as number) === 0 && (exitState.flags[f] as number) !== 0) {
            dirtyFlags.push(FLAG_NAMES[f] as string);
          }
        }
        if (dirtyFlags.length > 0) {
          return fail(
            "ct-secret-flag-not-erased",
            insn,
            "secret-erasure",
            "flags:" + dirtyFlags.join(","),
            `status flag(s) [${dirtyFlags.join(", ")}] retain secret taint at ${exitKind} (0x${insn.offset.toString(16)})`,
          );
        }
      }

      // 5. Check private stack and red-zone bytes (report exact lowest tainted [lo, hi] depth range)
      let firstDirty = -1;
      let lastDirty = -1;
      if (exitState.stack !== null) {
        for (let d = 1; d <= exitState.stack.length; d++) {
          if ((exitState.stack[d - 1] as number) !== 0) {
            if (firstDirty < 0) firstDirty = d;
            lastDirty = d;
          } else if (firstDirty >= 0) {
            break;
          }
        }
      }
      if (firstDirty >= 0) {
        return fail(
          "ct-secret-stack-not-erased",
          insn,
          "secret-erasure",
          "stack_depth:[" + String(firstDirty) + ".." + String(lastDirty) + "]",
          `private stack/red-zone depth [${String(firstDirty)}..${String(lastDirty)}] below entry rsp retains secret taint at ${exitKind} (0x${insn.offset.toString(16)})`,
        );
      }

      // 6. Check writable parameter memory regions via symbolic byte-interval coverage
      for (let r = 0; r < regionsMeta.length; r++) {
        const meta = regionsMeta[r] as RegionMeta;
        if (!meta.writable) continue;
        const rmap = exitState.regionMaps[r] as RegionTaintMap;
        if (!regionTaintIsDirty(rmap)) continue;
        if (rmap.uniform) {
          if (!byteSpanCoversFullParam(meta, secrets.outputs, secrets.erase.memory)) {
            return fail(
              "ct-secret-mem-not-erased",
              insn,
              "secret-erasure",
              "region:" + meta.paramName,
              `writable parameter '${meta.paramName}' retains secret taint and is not fully covered by secrets.outputs and secrets.erase.memory at ${exitKind} (0x${insn.offset.toString(16)})`,
            );
          }
          continue;
        }
        // Check exact tainted intervals against constant + full-span coverage in O(intervals + spans).
        if (byteSpanCoversFullParam(meta, secrets.outputs, secrets.erase.memory)) continue;
        const rawCovered: TaintByteInterval[] = [];
        for (let oi = 0; oi < secrets.outputs.length; oi++) {
          const o = secrets.outputs[oi] as SpecSecretOutput;
          if (o.ptr === meta.paramName && o.offBytes.kind === "const" && o.lenBytes.kind === "const") {
            rawCovered.push({ start: o.offBytes.value, end: o.offBytes.value + o.lenBytes.value });
          }
        }
        for (let ei = 0; ei < secrets.erase.memory.length; ei++) {
          const e = secrets.erase.memory[ei] as SpecSecretEraseMemory;
          if (e.ptr === meta.paramName && e.offBytes.kind === "const" && e.lenBytes.kind === "const") {
            rawCovered.push({ start: e.offBytes.value, end: e.offBytes.value + e.lenBytes.value });
          }
        }
        const uncovered = firstUncoveredTaintedByte(rmap, normalizeByteIntervals(rawCovered));
        if (uncovered >= 0) {
          return fail(
            "ct-secret-mem-not-erased",
            insn,
            "secret-erasure",
            meta.paramName + "[" + String(uncovered) + "]",
            `writable parameter '${meta.paramName}' retains secret taint at byte offset ${String(uncovered)} outside secrets.outputs and secrets.erase.memory at ${exitKind} (0x${insn.offset.toString(16)})`,
          );
        }
      }
    }
  }

  return {
    ok: true,
    model,
    assumedCpuFeature: assumedCpuFeatureForModel(model),
    doitmListRevision: doitmListRevisionForModel(model),
    cpuTimingModeAttested: false,
    latencyTableSha256: latencyTableSha256(model),
    transferTablesSha256: transferTablesSha256(),
    declassified,
    erasedRegsChecked: GPR_COUNT + VEC_COUNT + KMASK_COUNT,
    erasedStackBytes: maxErasedStackDepth,
    erasedMemorySpans: tier2Obligations.length,
    tier2EraseObligations: tier2Obligations,
  };
}
