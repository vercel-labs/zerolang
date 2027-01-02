/**
 * AArch64 (`linux-aarch64`) constant-time and secret-erasure taint verifier.
 *
 * Consumes the exact `DecodedInsn[]` and `FlowState[]` returned by `verifyLeafWithStates`
 * and runs a monotone two-point lattice (`0 = Public < 1 = Secret`) fixpoint in reverse
 * post-order over `buildCfg(insns)`.
 *
 * Tracks:
 *   - 31 GPRs (`x0..x30`) with partial-preserving writes (`movk`, `bfi`, `bfxil`, `bfc`)
 *   - 32 NEON/FP registers (`v0..v31`) with 2 64-bit lanes each (`lo64`, `hi64`),
 *     enforcing AAPCS64 upper-half erasure on `v8..v15` even when preserved
 *   - 4 PSTATE condition flags (`N`, `Z`, `C`, `V`) with exact condition masks and
 *     `ccmp`/`ccmn` condition reads
 *   - Stack frame bytes via the shared `frameAccessRange(flowState.frame, disp, width)` helper
 *   - Parameter memory regions with contract `disjoint_pairs` aliasing, lazy COW byte
 *     tracking under a bounded aggregate byte budget, and interval-merged return coverage
 *   - Self-clearing guards requiring `insn.operandModifier !== true`
 */
import type { DecodedInsn, MemAccess } from "../../../arch/insn.ts";
import type { RoutineContract } from "../../../catalog/schema.ts";
import { checkDecodedArm64DitPreserved } from "../../../verify/arm64-dit-check.ts";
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
import { arm64GprIndex, arm64NormalizeReg } from "../../../verify/isa-arm64.ts";
import type { LeafProfile } from "../../../verify/isa-profile.ts";
import type { CertifiedJumpTable } from "../../../verify/jump-tables.ts";
import { canonicalArm64RegBase, type ProofHints } from "../hints.ts";
import type {
  RoutineSpec,
  SpecParam,
  SpecResult,
  SpecSecretClassification,
  SpecSecretEraseMemory,
  SpecSecretOutput,
  SpecSecrets,
} from "../types.ts";
import {
  ARM64_FLAG_C,
  ARM64_FLAG_COUNT,
  ARM64_FLAG_N,
  ARM64_FLAG_NAMES,
  ARM64_FLAG_V,
  ARM64_FLAG_Z,
  arm64ConditionFlagsMask,
  assumedCpuFeatureForArm64Model,
  latencyTableArm64Sha256,
  lookupArm64Latency,
  transferTablesArm64Sha256,
  type Arm64CtModelId,
} from "./tables-arm64.ts";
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
import type {
  CalleeSideChannelSummary,
  DeclassifiedEntry,
  SideChannelCallOptions,
  SideChannelResult,
  SideChannelViolation,
  Tier2EraseObligation,
} from "./types.ts";

const MAX_RPO_PASSES = 64;
const MAX_TAINT_TOTAL_BYTES = 16 * 1024 * 1024;
const NUM_GPRS = 31;
const NUM_VECS = 32;
const VEC_LANES = 2;

const GPR_LANE_LOW8 = 0x1;   // bits[0..7]
const GPR_LANE_LOW16 = 0x3;  // bits[0..15]
const GPR_LANE_LOW32 = 0x7;  // bits[0..31]
const GPR_LANE_FULL64 = 0xf; // bits[0..63]

const EMPTY_U8 = new Uint8Array(0);

type Arm64TaintState = {
  gpr: Uint8Array;
  vec: Uint8Array;
  flags: Uint8Array;
  fpsrQc: number;
  stack: Uint8Array;
  stackDirty: boolean;
  regions: Uint8Array;
  regionMaps: RegionTaintMap[];
};

type ByteBudget = {
  allocated: number;
  limit: number;
  exceeded: boolean;
};

function chargeArm64IntervalsBudget(budget: ByteBudget, map: RegionTaintMap): boolean {
  if (map.uniform || map.intervals.length === 0) return true;
  const bytes = map.intervals.length * BYTES_PER_TAINT_INTERVAL;
  budget.allocated += bytes;
  if (budget.allocated > budget.limit) {
    budget.exceeded = true;
    return false;
  }
  return true;
}

type RegionMeta = {
  regionId: string;
  paramName: string;
  writable: boolean;
  fixedSpan: number | null;
  spanParam: string | null;
  spanParamRegIdx: number;
};

function resolveCanonicalArm64RegionSpan(
  p: SpecParam & { kind: "ptr" },
): { fixedSpan: number | null; spanParam: string | null } {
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

function hasOtherArm64SecretAlias(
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

function arm64FlowProvesLenCoversSpanParam(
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

function arm64CalleeOutputsOverlapErase(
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

function allocU8(len: number, budget: ByteBudget): Uint8Array {
  if (len <= 0) return EMPTY_U8;
  budget.allocated += len;
  if (budget.allocated > budget.limit) {
    budget.exceeded = true;
    return EMPTY_U8;
  }
  return new Uint8Array(len);
}

function cloneU8(src: Uint8Array, budget: ByteBudget): Uint8Array {
  if (src.length === 0) return EMPTY_U8;
  const out = allocU8(src.length, budget);
  if (budget.exceeded) return EMPTY_U8;
  for (let i = 0; i < src.length; i++) out[i] = src[i] as number;
  return out;
}

function allocZeroState(
  regionsMeta: readonly RegionMeta[],
  budget: ByteBudget,
): Arm64TaintState {
  const regionMaps: RegionTaintMap[] = [];
  for (let i = 0; i < regionsMeta.length; i++) {
    regionMaps.push(EMPTY_REGION_TAINT);
  }
  return {
    gpr: allocU8(NUM_GPRS, budget),
    vec: allocU8(NUM_VECS * VEC_LANES, budget),
    flags: allocU8(ARM64_FLAG_COUNT, budget),
    fpsrQc: 0,
    stack: EMPTY_U8,
    stackDirty: false,
    regions: allocU8(regionsMeta.length, budget),
    regionMaps,
  };
}

function cloneState(src: Arm64TaintState, budget: ByteBudget): Arm64TaintState {
  const rm: RegionTaintMap[] = [];
  for (let i = 0; i < src.regionMaps.length; i++) {
    rm.push(src.regionMaps[i] as RegionTaintMap);
  }
  return {
    gpr: cloneU8(src.gpr, budget),
    vec: cloneU8(src.vec, budget),
    flags: cloneU8(src.flags, budget),
    fpsrQc: src.fpsrQc,
    stack: src.stack,
    stackDirty: false,
    regions: cloneU8(src.regions, budget),
    regionMaps: rm,
  };
}

function ensureStackWritable(st: Arm64TaintState, maxStack: number, budget: ByteBudget): Uint8Array {
  if (st.stackDirty) return st.stack;
  st.stack = st.stack.length === 0 ? allocU8(maxStack, budget) : cloneU8(st.stack, budget);
  st.stackDirty = true;
  return st.stack;
}

function joinStateInto(
  dst: Arm64TaintState,
  src: Arm64TaintState,
  maxStack: number,
  regionsMeta: readonly RegionMeta[],
  budget: ByteBudget,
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
  for (let i = 0; i < dst.flags.length; i++) {
    const n = (dst.flags[i] as number) | (src.flags[i] as number);
    if (n !== dst.flags[i]) { dst.flags[i] = n; changed = true; }
  }
  const nQc = dst.fpsrQc | src.fpsrQc;
  if (nQc !== dst.fpsrQc) { dst.fpsrQc = nQc; changed = true; }
  if (src.stack.length > 0) {
    if (dst.stack.length === 0) {
      dst.stack = src.stack;
      dst.stackDirty = false;
      changed = true;
    } else if (dst.stack !== src.stack) {
      let needsWrite = false;
      for (let i = 0; i < src.stack.length; i++) {
        if (((dst.stack[i] as number) | (src.stack[i] as number)) !== (dst.stack[i] as number)) {
          needsWrite = true;
          break;
        }
      }
      if (needsWrite) {
        const w = ensureStackWritable(dst, maxStack, budget);
        if (budget.exceeded) return true;
        for (let i = 0; i < w.length; i++) {
          const n = (w[i] as number) | (src.stack[i] as number);
          if (n !== w[i]) { w[i] = n; changed = true; }
        }
      }
    }
  }
  for (let i = 0; i < dst.regionMaps.length; i++) {
    const dm = dst.regionMaps[i] as RegionTaintMap;
    const sm = src.regionMaps[i] as RegionTaintMap;
    if (dm === sm) continue;
    const joined = regionTaintJoin(dm, sm, (regionsMeta[i] as RegionMeta).fixedSpan);
    if (!regionTaintEquals(dm, joined)) {
      if (!chargeArm64IntervalsBudget(budget, joined)) return true;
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

function parseArm64Gpr(reg: string): number {
  const r = reg.toLowerCase();
  if (r === "xzr" || r === "wzr") return -2;
  if (r === "sp") return -3;
  if (r === "fp") return 29;
  if (r === "lr") return 30;
  if (r.length >= 2 && (r[0] === "x" || r[0] === "w")) {
    const n = Number(r.slice(1));
    if (Number.isInteger(n) && n >= 0 && n <= 30) return n;
  }
  return -1;
}

type VecParsed = { idx: number; is128: boolean };

function parseArm64Vec(reg: string, opWidth: number): VecParsed | null {
  const r = reg.toLowerCase();
  if (r.length < 2) return null;
  const p = r[0] as string;
  if (p !== "v" && p !== "q" && p !== "d" && p !== "s" && p !== "h" && p !== "b") return null;
  const n = Number(r.slice(1));
  if (!Number.isInteger(n) || n < 0 || n >= NUM_VECS) return null;
  if (p === "q") return { idx: n, is128: true };
  if (p === "v") return { idx: n, is128: opWidth > 64 };
  return { idx: n, is128: false };
}

function widthToArm64GprLanes(width: number): number {
  if (width <= 8) return GPR_LANE_LOW8;
  if (width <= 16) return GPR_LANE_LOW16;
  if (width <= 32) return GPR_LANE_LOW32;
  return GPR_LANE_FULL64;
}

function sortWidthBits(sort: string | undefined): number {
  if (sort === "bool" || sort === "u8" || sort === "i8") return 8;
  if (sort === "u16" || sort === "i16") return 16;
  if (sort === "u32" || sort === "i32") return 32;
  return 64;
}

function formatArm64GprLanes(mask: number): string {
  if ((mask & GPR_LANE_FULL64) === GPR_LANE_FULL64) return "bits[0..63]";
  if ((mask & GPR_LANE_FULL64) === 0x8) return "bits[32..63]";
  if ((mask & GPR_LANE_FULL64) === GPR_LANE_LOW32) return "bits[0..31]";
  if ((mask & GPR_LANE_FULL64) === 0x6) return "bits[8..31]";
  if ((mask & GPR_LANE_FULL64) === 0xe) return "bits[8..63]";
  if ((mask & GPR_LANE_FULL64) === 0xc) return "bits[16..63]";
  if ((mask & GPR_LANE_FULL64) === 0x4) return "bits[16..31]";
  if ((mask & GPR_LANE_FULL64) === GPR_LANE_LOW16) return "bits[0..15]";
  if ((mask & GPR_LANE_FULL64) === GPR_LANE_LOW8) return "bits[0..7]";
  return "lanes:0x" + (mask & GPR_LANE_FULL64).toString(16);
}

function isArm64SaturatingOp(opName: string): boolean {
  return (
    opName.startsWith("sq") ||
    opName.startsWith("uq") ||
    opName.startsWith("suq") ||
    opName.startsWith("usq")
  );
}

function arm64WriteLanesForInsn(insn: DecodedInsn, reg: string): number {
  const op = insn.opName;
  if (op === "ldrb" || op === "ldurb" || op === "uxtb" || op === "cset") return GPR_LANE_LOW8;
  if (op === "ldrh" || op === "ldurh" || op === "uxth") return GPR_LANE_LOW16;
  if (op === "uxtw") return GPR_LANE_LOW32;
  if ((op === "and" || op === "ands") && insn.immediate !== null && insn.immediate >= 0) {
    if (insn.immediate <= 0xff) return GPR_LANE_LOW8;
    if (insn.immediate <= 0xffff) return GPR_LANE_LOW16;
    if (insn.immediate <= 0xffffffff) return GPR_LANE_LOW32;
  }
  const r = reg.toLowerCase();
  if (r.startsWith("w") || insn.opWidth <= 32) return GPR_LANE_LOW32;
  return GPR_LANE_FULL64;
}

function readRegTaint(st: Arm64TaintState, reg: string, opWidth: number): number {
  const g = parseArm64Gpr(reg);
  if (g === -2 || g === -3) return 0;
  if (g >= 0) {
    const r = reg.toLowerCase();
    const mask =
      opWidth <= 8
        ? GPR_LANE_LOW8
        : opWidth <= 16
          ? GPR_LANE_LOW16
          : r.startsWith("w") || opWidth <= 32
            ? GPR_LANE_LOW32
            : GPR_LANE_FULL64;
    return ((st.gpr[g] as number) & mask) !== 0 ? 1 : 0;
  }
  const v = parseArm64Vec(reg, opWidth);
  if (v !== null) {
    const lo = st.vec[v.idx * VEC_LANES] as number;
    const hi = v.is128 ? (st.vec[v.idx * VEC_LANES + 1] as number) : 0;
    return lo | hi;
  }
  return 0;
}

function writeRegTaint(
  st: Arm64TaintState,
  reg: string,
  opWidth: number,
  taint: number,
  partialPreserve: boolean,
  explicitLanes?: number,
): void {
  const g = parseArm64Gpr(reg);
  if (g === -2 || g === -3) return;
  if (g >= 0) {
    const r = reg.toLowerCase();
    const is32 = r.startsWith("w") || opWidth <= 32;
    const dstMask = explicitLanes !== undefined ? explicitLanes : is32 ? GPR_LANE_LOW32 : GPR_LANE_FULL64;
    const newBits = (taint & 1) !== 0 ? dstMask : 0;
    if (partialPreserve) {
      // On AArch64, even partial writes to wN architecturally zero bits[32..63].
      const kept = is32 ? ((st.gpr[g] as number) & GPR_LANE_LOW32) : (st.gpr[g] as number);
      st.gpr[g] = kept | newBits;
    } else {
      st.gpr[g] = newBits;
    }
    return;
  }
  const v = parseArm64Vec(reg, opWidth);
  if (v !== null) {
    const base = v.idx * VEC_LANES;
    if (v.is128) {
      if (partialPreserve) {
        st.vec[base] = (st.vec[base] as number) | (taint & 1);
        st.vec[base + 1] = (st.vec[base + 1] as number) | (taint & 1);
      } else {
        st.vec[base] = taint & 1;
        st.vec[base + 1] = taint & 1;
      }
    } else {
      st.vec[base] = partialPreserve ? ((st.vec[base] as number) | (taint & 1)) : (taint & 1);
      st.vec[base + 1] = 0;
    }
  }
}

function readFlagsByMask(st: Arm64TaintState, mask: number): number {
  let t = 0;
  for (let i = 0; i < ARM64_FLAG_COUNT; i++) {
    if ((mask & (1 << i)) !== 0) t |= st.flags[i] as number;
  }
  return t;
}

function readsDstReg(insn: DecodedInsn): boolean {
  if (insn.dstReg === null) return false;
  const dstNorm = arm64NormalizeReg(insn.dstReg);
  for (let i = 0; i < insn.readsRegs.length; i++) {
    if (arm64NormalizeReg(insn.readsRegs[i] as string) === dstNorm) return true;
  }
  return false;
}

function isArm64SelfClear(insn: DecodedInsn): boolean {
  if (insn.memAccess.length > 0) return false;
  if (insn.operandModifier === true) return false;
  const op = insn.opName;
  if ((op === "movz" || op === "movn" || op === "movi" || op === "mvni") && insn.readsRegs.length === 0) return true;
  if ((op === "mov" || op === "fmov") && insn.srcReg !== null && parseArm64Gpr(insn.srcReg) === -2 && !readsDstReg(insn)) {
    return true;
  }
  if ((op === "mov" || op === "orr") && insn.immediate !== null && insn.readsRegs.length === 0) return true;
  if (op === "and" && insn.immediate === 0) return true;
  if (op === "eor" || op === "sub" || op === "subs" || op === "bic" || op === "bics") {
    if (insn.srcReg !== null && insn.srcReg2 !== null && insn.srcReg.toLowerCase() === insn.srcReg2.toLowerCase()) {
      return true;
    }
  }
  return false;
}

function isArm64PartialPreserve(insn: DecodedInsn): boolean {
  const opName = insn.opName;
  if (
    opName === "movk" ||
    opName === "bfi" ||
    opName === "bfxil" ||
    opName === "bfc" ||
    opName === "bsl" ||
    opName === "bit" ||
    opName === "bif" ||
    opName === "tbx"
  ) {
    return true;
  }
  // NEON lane inserts (e.g. `mov vN.s[i], wM`, `mov vN.s[i], vM.s[j]`, `fmov vN.d[1], xM`)
  // preserve untouched lanes and include their destination register in readsRegs.
  if (insn.opClass === "neon_mov" && (opName === "mov" || opName === "fmov") && readsDstReg(insn)) {
    return true;
  }
  return false;
}

function computeRpo(cfgSucc: readonly (readonly number[])[], count: number): { reachable: boolean[]; rpo: number[] } {
  const reachable: boolean[] = [];
  for (let i = 0; i < count; i++) reachable.push(false);
  const post: number[] = [];
  if (count === 0) return { reachable, rpo: [] };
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

function resolveAccessOffset(flowState: FlowState, ptrVal: PtrVal, access: MemAccess): number | null {
  if (ptrVal.offLo !== ptrVal.offHi) return null;
  let off = ptrVal.offLo + access.disp;
  if (access.index !== null) {
    const idxIdx = arm64GprIndex(arm64NormalizeReg(access.index));
    const idxVal = idxIdx >= 0 ? flowState.regs[idxIdx] : undefined;
    if (idxVal === undefined || !isInt(idxVal) || idxVal.lo !== idxVal.hi) return null;
    off += idxVal.lo * access.scale;
  }
  return off >= 0 ? off : null;
}

function readMemTaint(
  st: Arm64TaintState,
  flowState: FlowState,
  access: MemAccess,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
): number {
  if (access.ripRelative || access.base === null) return 0;
  const normBase = arm64NormalizeReg(access.base);
  if (normBase === "sp") {
    if (st.stack.length === 0) return 0;
    const range = frameAccessRange(flowState.frame, access.disp, access.width);
    const lo = range.lo < 1 ? 1 : range.lo;
    const hi = range.hi > st.stack.length ? st.stack.length : range.hi;
    let t = 0;
    for (let d = lo; d <= hi; d++) t |= st.stack[d - 1] as number;
    return t;
  }
  const baseIdx = arm64GprIndex(normBase);
  if (baseIdx < 0) return 0;
  const val = flowState.regs[baseIdx];
  if (val === undefined || !isPtr(val)) {
    let anySec = 0;
    for (let i = 0; i < st.regions.length; i++) anySec |= st.regions[i] as number;
    return anySec;
  }
  const bases = ptrBases(val);
  if (bases.length === 1) {
    const rIdx = findRegionIndexById(regionsMeta, bases[0] as string);
    if (rIdx >= 0) {
      const meta = regionsMeta[rIdx] as RegionMeta;
      const off = resolveAccessOffset(flowState, val, access);
      if (off !== null && (meta.fixedSpan === null || off + access.width <= meta.fixedSpan)) {
        if (!hasOtherArm64SecretAlias(st.regions, rIdx, aliasMatrix)) {
          return regionTaintOverlapsRange(st.regionMaps[rIdx] as RegionTaintMap, off, off + access.width) ? 1 : 0;
        }
      }
    }
  }
  let t = 0;
  for (let i = 0; i < bases.length; i++) {
    const rIdx = findRegionIndexById(regionsMeta, bases[i] as string);
    if (rIdx >= 0) {
      const row = aliasMatrix[rIdx] as readonly boolean[];
      for (let j = 0; j < regionsMeta.length; j++) {
        if (row[j] === true) t |= st.regions[j] as number;
      }
    } else {
      t = 1;
    }
  }
  return t;
}

function writeMemTaint(
  st: Arm64TaintState,
  flowState: FlowState,
  access: MemAccess,
  taint: number,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  maxStack: number,
  budget: ByteBudget,
): void {
  if (access.ripRelative || access.base === null) return;
  const normBase = arm64NormalizeReg(access.base);
  if (normBase === "sp") {
    if (taint === 0 && st.stack.length === 0) return;
    const range = frameAccessRange(flowState.frame, access.disp, access.width);
    const lo = range.lo < 1 ? 1 : range.lo;
    const hi = range.hi > maxStack ? maxStack : range.hi;
    if (lo > hi) return;
    const stk = ensureStackWritable(st, maxStack, budget);
    if (budget.exceeded) return;
    for (let d = lo; d <= hi; d++) stk[d - 1] = taint & 1;
    return;
  }
  const baseIdx = arm64GprIndex(normBase);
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
          if (!chargeArm64IntervalsBudget(budget, updated)) return;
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
        if (!hasOtherArm64SecretAlias(st.regions, rIdx, aliasMatrix)) {
          const updated = regionTaintSubtractRange(curMap, off, off + access.width, meta.fixedSpan);
          if (!chargeArm64IntervalsBudget(budget, updated)) return;
          st.regionMaps[rIdx] = updated;
          st.regions[rIdx] = regionTaintIsDirty(updated) ? 1 : 0;
        }
      }
    }
  }
}

/**
 * Interprocedural CT summary helpers for AArch64 (`bl` direct calls and out-of-slice `b` tail calls).
 *
 * Precedent: Almeida, Barbosa, Barthe, Dupressoir, Emmi, "Verifying Constant-Time Implementations"
 * (USENIX Security 2016, `ct-verif`) and Barthe et al. (CCS 2014) — modular constant-time summary
 * composition keyed by `(rangeId, entryOffset)` and pinned by code/model digests.
 */
function findArm64CalleeSummary(
  summaries: readonly CalleeSideChannelSummary[] | undefined,
  rangeId: string,
  entryOffset: number,
): CalleeSideChannelSummary | null {
  if (summaries === undefined) return null;
  for (let i = 0; i < summaries.length; i++) {
    const s = summaries[i] as CalleeSideChannelSummary;
    if (s.rangeId === rangeId && (s.entryOffset ?? 0) === entryOffset) return s;
  }
  return null;
}

function arm64CallEntryOffset(insn: DecodedInsn, ctx: CallContext, target: CallTarget): number {
  const rel = insn.branchTarget;
  if (rel === null) return -1;
  return ctx.callerVa + rel - target.entryVa;
}

function validateArm64CalleeSummary(
  insn: DecodedInsn,
  target: CallTarget,
  summary: CalleeSideChannelSummary | null,
  entryOffset: number,
  model: Arm64CtModelId,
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

function arm64ContractParamWidth(cp: RoutineContract["abi"]["params"][number]): number {
  if (cp.kind === "int") return cp.width;
  if (cp.kind === "f32") return 32;
  if (cp.kind === "f64") return 64;
  if (cp.kind === "vec4f") return 128;
  return 64;
}

function arm64ContractReturnWidth(cr: RoutineContract["abi"]["returns"][number]): number {
  if (cr.kind === "int") return cr.width;
  if (cr.kind === "f32") return 32;
  if (cr.kind === "f64") return 64;
  if (cr.kind === "vec4f") return 128;
  return 64;
}

function checkArm64CallSiteAndArgs(
  pre: Arm64TaintState,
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
  const calleeParamVecs = new Map<number, boolean>();
  for (let i = 0; i < calleeParams.length; i++) {
    const cp = calleeParams[i] as (typeof calleeParams)[number];
    const gIdx = parseArm64Gpr(cp.reg);
    if (gIdx >= 0) {
      calleeParamGprs.add(gIdx);
      continue;
    }
    const vp = parseArm64Vec(cp.reg, arm64ContractParamWidth(cp));
    if (vp !== null) {
      const prev = calleeParamVecs.get(vp.idx) === true;
      calleeParamVecs.set(vp.idx, prev || vp.is128);
    }
  }

  // 1. Cleanliness check: every non-parameter GPR, NEON vector lane, PSTATE flag, FPSR.QC, and stack byte must be Public.
  const kindLabel = isTailCall ? "tail-call" : "call";
  for (let g = 0; g < NUM_GPRS; g++) {
    if (calleeParamGprs.has(g)) continue;
    const mask = pre.gpr[g] as number;
    if (mask !== 0) {
      return fail(
        "ct-callee-dirty-call-site",
        insn,
        "interprocedural",
        `x${String(g)}:${formatArm64GprLanes(mask)}`,
        `non-parameter register 'x${String(g)}' holds secret taint at ${kindLabel} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }
  for (let v = 0; v < NUM_VECS; v++) {
    const lo = pre.vec[v * VEC_LANES] as number;
    const hi = pre.vec[v * VEC_LANES + 1] as number;
    const isParamVec = calleeParamVecs.has(v);
    const paramIs128 = calleeParamVecs.get(v) === true;
    if (!isParamVec && lo !== 0) {
      return fail(
        "ct-callee-dirty-call-site",
        insn,
        "interprocedural",
        `v${String(v)}:bits[0..63]`,
        `non-parameter vector register 'v${String(v)}' low 64 bits hold secret taint at ${kindLabel} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
    if ((!isParamVec || !paramIs128) && hi !== 0) {
      return fail(
        "ct-callee-dirty-call-site",
        insn,
        "interprocedural",
        `v${String(v)}:bits[64..127]`,
        `vector register 'v${String(v)}' upper 64 bits hold secret taint at ${kindLabel} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }
  for (let f = 0; f < ARM64_FLAG_COUNT; f++) {
    if ((pre.flags[f] as number) !== 0) {
      const fname = ARM64_FLAG_NAMES[f] as string;
      return fail(
        "ct-callee-dirty-call-site",
        insn,
        "interprocedural",
        "flag:" + fname,
        `PSTATE flag '${fname}' holds secret taint at ${kindLabel} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }
  if (pre.fpsrQc !== 0) {
    return fail(
      "ct-callee-dirty-call-site",
      insn,
      "interprocedural",
      "fpsr.qc",
      `sticky saturation flag 'FPSR.QC' holds secret taint at ${kindLabel} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
    );
  }
  if (pre.stack.length > 0) {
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
        `stack[depth=${String(firstDirty)}..${String(lastDirty)}]`,
        `stack depth [${String(firstDirty)}..${String(lastDirty)}] holds secret taint at ${kindLabel} to '${target.rangeId}' (0x${insn.offset.toString(16)})`,
      );
    }
  }

  // 2. Argument classification check: secret values or secret pointees require matching callee secret scope.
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
    const gIdx = parseArm64Gpr(cp.reg);
    if (gIdx >= 0) {
      if ((pre.gpr[gIdx] as number) !== 0 && !acceptsValue) {
        return fail(
          "ct-callee-secret-arg",
          insn,
          "interprocedural",
          `${target.rangeId}:${cp.name}`,
          `secret value in '${cp.reg}' passed to public parameter '${cp.name}' of '${target.rangeId}' at 0x${insn.offset.toString(16)}`,
        );
      }
      if (cp.kind === "ptr" || cp.kind === "struct_ptr") {
        const rv = flowState.regs[gIdx];
        if (rv !== undefined && isPtr(rv)) {
          const bases = ptrBases(rv);
          let pointeeSecret = false;
          let anyStackTainted = false;
          for (let sb = 0; sb < pre.stack.length; sb++) {
            if ((pre.stack[sb] as number) !== 0) { anyStackTainted = true; break; }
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
      continue;
    }
    const vp = parseArm64Vec(cp.reg, arm64ContractParamWidth(cp));
    if (vp !== null) {
      const vt = (pre.vec[vp.idx * VEC_LANES] as number) | (vp.is128 ? (pre.vec[vp.idx * VEC_LANES + 1] as number) : 0);
      if (vt !== 0 && !acceptsValue) {
        return fail(
          "ct-callee-secret-arg",
          insn,
          "interprocedural",
          `${target.rangeId}:${cp.name}`,
          `secret vector value in '${cp.reg}' passed to public parameter '${cp.name}' of '${target.rangeId}' at 0x${insn.offset.toString(16)}`,
        );
      }
    }
  }
  return null;
}

function applyArm64CalleeSummaryToState(
  pre: Arm64TaintState,
  insn: DecodedInsn,
  flowState: FlowState,
  target: CallTarget,
  validSum: CalleeSideChannelSummary,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  enforceCt: boolean,
  isTailCall: boolean,
  budget: ByteBudget,
  transitiveDeclassified: DeclassifiedEntry[] | null,
): { ok: true; state: Arm64TaintState } | SideChannelViolation {
  const next = cloneState(pre, budget);
  if (budget.exceeded) {
    return fail("ct-analysis-budget", insn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(budget.limit)} bytes)`);
  }

  // Callee guarantees erasure of every clobbered GPR, NEON vector, PSTATE flag, and FPSR.QC.
  for (let i = 0; i < target.contract.abi.clobbers.length; i++) {
    const cl = (target.contract.abi.clobbers[i] as string).toLowerCase();
    if (cl === "flags") {
      for (let f = 0; f < ARM64_FLAG_COUNT; f++) next.flags[f] = 0;
      continue;
    }
    const gIdx = parseArm64Gpr(cl);
    if (gIdx >= 0) { next.gpr[gIdx] = 0; continue; }
    const vp = parseArm64Vec(cl, 128);
    if (vp !== null) {
      next.vec[vp.idx * VEC_LANES] = 0;
      next.vec[vp.idx * VEC_LANES + 1] = 0;
    }
  }
  if (!isTailCall) {
    // `bl` writes the public return address into x30 (LR).
    next.gpr[30] = 0;
  }
  next.fpsrQc = 0;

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
    const crWidth = arm64ContractReturnWidth(cr);
    const gIdx = parseArm64Gpr(cr.reg);
    if (gIdx >= 0) {
      next.gpr[gIdx] = cls === "public" ? 0 : widthToArm64GprLanes(crWidth);
    } else {
      const vp = parseArm64Vec(cr.reg, crWidth);
      if (vp !== null) {
        const t = cls === "public" ? 0 : 1;
        next.vec[vp.idx * VEC_LANES] = t;
        next.vec[vp.idx * VEC_LANES + 1] = vp.is128 ? t : 0;
      }
    }
    if (enforceCt && cls === "declassified" && reason !== null && transitiveDeclassified !== null) {
      transitiveDeclassified.push({ target: `callee:${target.rangeId}:return:${cr.name}`, reason });
    }
  }

  // Propagate callee secret outputs into caller memory regions & log transitive declassifications.
  const calleeSecOuts = validSum.secrets !== null ? validSum.secrets.outputs : [];
  for (let i = 0; i < calleeSecOuts.length; i++) {
    const co = calleeSecOuts[i] as SpecSecretOutput;
    for (let p = 0; p < target.contract.abi.params.length; p++) {
      const cp = target.contract.abi.params[p] as (typeof target.contract.abi.params)[number];
      if (cp.name === co.ptr) {
        const gIdx = parseArm64Gpr(cp.reg);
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
                  if (!chargeArm64IntervalsBudget(budget, updated)) {
                    return fail("ct-analysis-budget", insn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(budget.limit)} bytes)`);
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
  // Precedent: Almeida et al. (ct-verif, USENIX Security 2016) & LLVM MemorySSA / GCC IPA-modref.
  const calleeErases = validSum.secrets !== null ? validSum.secrets.erase.memory : [];
  if (validSum.constantTime && validSum.secretErasure === "proved" && calleeErases.length > 0) {
    for (let i = 0; i < calleeErases.length; i++) {
      const em = calleeErases[i] as SpecSecretEraseMemory;
      if (arm64CalleeOutputsOverlapErase(calleeSecOuts, em.ptr, em.offBytes, em.lenBytes)) continue;
      let cp: (typeof target.contract.abi.params)[number] | null = null;
      for (let p = 0; p < target.contract.abi.params.length; p++) {
        const cand = target.contract.abi.params[p] as (typeof target.contract.abi.params)[number];
        if (cand.name === em.ptr) { cp = cand; break; }
      }
      if (cp === null || (cp.kind !== "ptr" && cp.kind !== "struct_ptr")) continue;
      const gIdx = parseArm64Gpr(cp.reg);
      const rv = gIdx >= 0 ? flowState.regs[gIdx] : undefined;
      if (rv === undefined || !isPtr(rv)) continue;
      const bases = ptrBases(rv);
      if (bases.length !== 1) continue;
      const rIdx = findRegionIndexById(regionsMeta, bases[0] as string);
      if (rIdx < 0) continue;
      const meta = regionsMeta[rIdx] as RegionMeta;
      if (!meta.writable) continue;
      if (hasOtherArm64SecretAlias(next.regions, rIdx, aliasMatrix)) continue;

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
          if (!chargeArm64IntervalsBudget(budget, updated)) {
            return fail("ct-analysis-budget", insn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(budget.limit)} bytes)`);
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
            lpRegIdx = parseArm64Gpr(cand.reg);
            break;
          }
        }
        if (arm64FlowProvesLenCoversSpanParam(flowState, lpRegIdx, meta)) {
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

  return { ok: true, state: next };
}

function stepArm64Insn(
  pre: Arm64TaintState,
  insn: DecodedInsn,
  flowState: FlowState,
  model: Arm64CtModelId,
  maxStack: number,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  enforceCt: boolean,
  budget: ByteBudget,
  contract: RoutineContract,
  callOpts: SideChannelCallOptions | null,
  tailCallOffsets: ReadonlySet<number>,
  certifiedJtOffsets: ReadonlySet<number>,
  expectedLatSha: string,
  expectedTransferSha: string,
  transitiveDeclassified: DeclassifiedEntry[] | null,
): { ok: true; state: Arm64TaintState } | SideChannelViolation {
  const op = insn.opName;

  if (op === "blr" || insn.opClass === "call_indirect") {
    return fail(
      "ct-call-unsupported",
      insn,
      "constant-time",
      op,
      `indirect calls ('${op}') inside secret-annotated AArch64 routines are not supported at offset 0x${insn.offset.toString(16)}`,
    );
  }
  if (op === "bl") {
    const callCtx = callOpts?.callCtx ?? null;
    if (callCtx === null) {
      return fail(
        "ct-call-unsupported",
        insn,
        "constant-time",
        op,
        `calls inside secret-annotated AArch64 routines require a verified CallContext and calleeSummaries at offset 0x${insn.offset.toString(16)}`,
      );
    }
    const resolved = resolveCallTarget(insn, callCtx, "call", contract);
    if (!resolved.ok) {
      return fail("ct-callee-unverified", insn, "interprocedural", resolved.violation.code, resolved.violation.message);
    }
    const target = resolved.target;
    const entryOffset = arm64CallEntryOffset(insn, callCtx, target);
    const summary = findArm64CalleeSummary(callOpts?.calleeSummaries, target.rangeId, entryOffset);
    const sumErr = validateArm64CalleeSummary(insn, target, summary, entryOffset, model, expectedLatSha, expectedTransferSha);
    if (sumErr !== null) return sumErr;
    const validSum = summary as CalleeSideChannelSummary;
    if (enforceCt) {
      const siteErr = checkArm64CallSiteAndArgs(pre, insn, flowState, target, validSum, regionsMeta, aliasMatrix, false);
      if (siteErr !== null) return siteErr;
    }
    return applyArm64CalleeSummaryToState(
      pre,
      insn,
      flowState,
      target,
      validSum,
      regionsMeta,
      aliasMatrix,
      enforceCt,
      false,
      budget,
      transitiveDeclassified,
    );
  }
  if (op === "b" && tailCallOffsets.has(insn.offset)) {
    const callCtx = callOpts?.callCtx ?? null;
    if (callCtx === null) {
      return fail(
        "ct-call-unsupported",
        insn,
        "constant-time",
        "tail-call",
        `tail calls inside secret-annotated AArch64 routines require a verified CallContext and calleeSummaries at offset 0x${insn.offset.toString(16)}`,
      );
    }
    const resolved = resolveCallTarget(insn, callCtx, "tail-call", contract);
    if (!resolved.ok) {
      return fail("ct-callee-unverified", insn, "interprocedural", resolved.violation.code, resolved.violation.message);
    }
    const target = resolved.target;
    const entryOffset = arm64CallEntryOffset(insn, callCtx, target);
    const summary = findArm64CalleeSummary(callOpts?.calleeSummaries, target.rangeId, entryOffset);
    const sumErr = validateArm64CalleeSummary(insn, target, summary, entryOffset, model, expectedLatSha, expectedTransferSha);
    if (sumErr !== null) return sumErr;
    const validSum = summary as CalleeSideChannelSummary;
    if (enforceCt) {
      const siteErr = checkArm64CallSiteAndArgs(pre, insn, flowState, target, validSum, regionsMeta, aliasMatrix, true);
      if (siteErr !== null) return siteErr;
    }
    return applyArm64CalleeSummaryToState(
      pre,
      insn,
      flowState,
      target,
      validSum,
      regionsMeta,
      aliasMatrix,
      enforceCt,
      true,
      budget,
      transitiveDeclassified,
    );
  }
  if (op === "br") {
    if (!certifiedJtOffsets.has(insn.offset)) {
      return fail(
        "ct-indirect-branch-unsupported",
        insn,
        "constant-time",
        "br",
        `indirect branch '${op}' requires a certified jump table at offset 0x${insn.offset.toString(16)}`,
      );
    }
    const tgt = insn.srcReg ?? (insn.readsRegs[0] as string | undefined) ?? null;
    if (enforceCt && tgt !== null && readRegTaint(pre, tgt, 64) !== 0) {
      return fail("ct-secret-indirect-branch", insn, "constant-time", tgt, `indirect branch '${op}' uses secret target register '${tgt}' at offset 0x${insn.offset.toString(16)}`);
    }
    return { ok: true, state: cloneState(pre, budget) };
  }

  const latency = lookupArm64Latency(op, model);
  if (latency === null) {
    return fail("ct-unclassified-insn", insn, "latency-table", op, `AArch64 instruction '${op}' is absent from latency table '${model}' at offset 0x${insn.offset.toString(16)}`);
  }

  // Conditional branches
  if (op === "cbz" || op === "cbnz" || op === "tbz" || op === "tbnz") {
    const tested = insn.srcReg ?? (insn.readsRegs[0] as string | undefined) ?? null;
    if (enforceCt && tested !== null && readRegTaint(pre, tested, insn.opWidth) !== 0) {
      return fail("ct-secret-branch", insn, "constant-time", op + ":" + tested, `conditional branch '${op}' tests secret register '${tested}' at offset 0x${insn.offset.toString(16)}`);
    }
    return { ok: true, state: cloneState(pre, budget) };
  }
  if (insn.branchKind === "jcc" || op.startsWith("b.")) {
    const mask = arm64ConditionFlagsMask(insn.condition);
    if (enforceCt && readFlagsByMask(pre, mask) !== 0) {
      return fail("ct-secret-branch", insn, "constant-time", op + ":" + (insn.condition ?? "cc"), `conditional branch '${op}' depends on secret PSTATE flag at offset 0x${insn.offset.toString(16)}`);
    }
    return { ok: true, state: cloneState(pre, budget) };
  }
  if (
    op === "b" || op === "nop" || op === "ret" || op === "retaa" || op === "retab" ||
    op === "bti" || op === "paciasp" || op === "autiasp" || op === "pacibsp" || op === "autibsp" || op === "xpaclri"
  ) {
    return { ok: true, state: cloneState(pre, budget) };
  }

  // Memory address checks
  const addrRegSet = new Set<string>();
  for (let i = 0; i < insn.memAccess.length; i++) {
    const m = insn.memAccess[i] as MemAccess;
    if (m.base !== null) {
      addrRegSet.add(m.base.toLowerCase());
      if (enforceCt && readRegTaint(pre, m.base, 64) !== 0) {
        return fail("ct-secret-mem-addr", insn, "constant-time", m.base, `memory address base '${m.base}' is secret at offset 0x${insn.offset.toString(16)}`);
      }
    }
    if (m.index !== null) {
      addrRegSet.add(m.index.toLowerCase());
      if (enforceCt && readRegTaint(pre, m.index, 64) !== 0) {
        return fail("ct-secret-mem-addr", insn, "constant-time", m.index, `memory address index '${m.index}' is secret at offset 0x${insn.offset.toString(16)}`);
      }
    }
  }

  // Variable-register shift/rotate count check
  if (latency === "fixed_public_ctrl" && insn.immediate === null) {
    const cntReg = insn.srcReg2 ?? (insn.readsRegs.length >= 2 ? (insn.readsRegs[1] as string) : null);
    if (enforceCt && cntReg !== null && readRegTaint(pre, cntReg, insn.opWidth) !== 0) {
      return fail(
        "ct-secret-var-latency",
        insn,
        "constant-time",
        op + ":" + cntReg,
        `variable shift/rotate '${op}' uses secret count register '${cntReg}' at offset 0x${insn.offset.toString(16)}`,
      );
    }
  }

  const next = cloneState(pre, budget);
  if (budget.exceeded) {
    return fail("ct-analysis-budget", insn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(budget.limit)} bytes)`);
  }

  let tIn = 0;
  const readsCondFlags =
    op === "csel" || op === "csinc" || op === "csinv" || op === "csneg" ||
    op === "cset" || op === "csetm" || op === "cinc" || op === "cinv" || op === "cneg" ||
    op === "ccmp" || op === "ccmn" || op === "fcsel";
  if (readsCondFlags) {
    tIn |= readFlagsByMask(pre, arm64ConditionFlagsMask(insn.condition));
  }
  if (
    insn.opClass === "alu_carry" ||
    op === "adc" || op === "adcs" || op === "sbc" || op === "sbcs" || op === "ngc" || op === "ngcs"
  ) {
    tIn |= pre.flags[ARM64_FLAG_C] as number;
  }

  const selfClear = isArm64SelfClear(insn);

  if (!selfClear) {
    const isVecLaneExtractToGpr =
      insn.opClass === "neon_mov" &&
      (op === "umov" || op === "smov" || op === "mov") &&
      insn.dstReg !== null &&
      parseArm64Gpr(insn.dstReg) >= 0;
    for (let i = 0; i < insn.readsRegs.length; i++) {
      const r = insn.readsRegs[i] as string;
      if (insn.memAccess.length > 0 && addrRegSet.has(r.toLowerCase())) continue;
      const readWidth = isVecLaneExtractToGpr ? 128 : (insn.srcWidth || insn.opWidth);
      tIn |= readRegTaint(pre, r, readWidth);
    }
    for (let i = 0; i < insn.memAccess.length; i++) {
      const m = insn.memAccess[i] as MemAccess;
      if (m.kind === "read" || m.kind === "readwrite") {
        tIn |= readMemTaint(pre, flowState, m, regionsMeta, aliasMatrix);
      }
    }
  }

  if (enforceCt && latency === "variable" && tIn !== 0) {
    return fail(
      "ct-secret-var-latency",
      insn,
      "constant-time",
      op,
      `variable-latency AArch64 instruction '${op}' receives secret operand under model '${model}' at offset 0x${insn.offset.toString(16)}`,
    );
  }

  const tOut = selfClear ? 0 : tIn;

  if ((op === "ldp" || op === "ldpsw") && insn.memAccess.length === 2 && insn.writesRegs.length >= 2) {
    // decode-arm64 emits writesRegs = [rt1, rt2] (plus [base] at index 2 when writeback !== "none").
    // Apply each load's taint to both destinations even when a destination overlaps the base register.
    const mt0 = readMemTaint(pre, flowState, insn.memAccess[0] as MemAccess, regionsMeta, aliasMatrix);
    const mt1 = readMemTaint(pre, flowState, insn.memAccess[1] as MemAccess, regionsMeta, aliasMatrix);
    writeRegTaint(next, insn.writesRegs[0] as string, insn.opWidth, mt0, false);
    writeRegTaint(next, insn.writesRegs[1] as string, insn.opWidth, mt1, false);
  } else if (op === "stp" && insn.memAccess.length === 2 && insn.readsRegs.length >= 2) {
    // decode-arm64 emits readsRegs = [rt1, rt2, base].
    const rt0 = readRegTaint(pre, insn.readsRegs[0] as string, insn.opWidth);
    const rt1 = readRegTaint(pre, insn.readsRegs[1] as string, insn.opWidth);
    writeMemTaint(next, flowState, insn.memAccess[0] as MemAccess, rt0, regionsMeta, aliasMatrix, maxStack, budget);
    if (budget.exceeded) {
      return fail("ct-analysis-budget", insn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(budget.limit)} bytes)`);
    }
    writeMemTaint(next, flowState, insn.memAccess[1] as MemAccess, rt1, regionsMeta, aliasMatrix, maxStack, budget);
    if (budget.exceeded) {
      return fail("ct-analysis-budget", insn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(budget.limit)} bytes)`);
    }
  } else {
    const partial = isArm64PartialPreserve(insn);
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const wr = insn.writesRegs[i] as string;
      if (insn.memAccess.length > 0 && addrRegSet.has(wr.toLowerCase()) && wr.toLowerCase() !== (insn.dstReg ?? "").toLowerCase()) {
        continue;
      }
      writeRegTaint(next, wr, insn.opWidth, tOut, partial, arm64WriteLanesForInsn(insn, wr));
    }
    for (let i = 0; i < insn.memAccess.length; i++) {
      const m = insn.memAccess[i] as MemAccess;
      if (m.kind === "write" || m.kind === "readwrite") {
        writeMemTaint(next, flowState, m, tOut, regionsMeta, aliasMatrix, maxStack, budget);
        if (budget.exceeded) {
          return fail("ct-analysis-budget", insn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(budget.limit)} bytes)`);
        }
      }
    }
  }

  // Sticky FPSR.QC saturation bit on NEON saturating ops
  if (isArm64SaturatingOp(op) && tOut !== 0) {
    next.fpsrQc = 1;
  }

  // Flag updates
  if (op === "ands" || op === "bics" || op === "tst") {
    next.flags[ARM64_FLAG_N] = tOut;
    next.flags[ARM64_FLAG_Z] = tOut;
    next.flags[ARM64_FLAG_C] = 0;
    next.flags[ARM64_FLAG_V] = 0;
  } else if (
    op === "adds" || op === "subs" || op === "adcs" || op === "sbcs" || op === "ngcs" ||
    op === "cmp" || op === "cmn" ||
    op === "negs" || op === "ccmp" || op === "ccmn" || op === "fcmp" || op === "fcmpe"
  ) {
    next.flags[ARM64_FLAG_N] = tOut;
    next.flags[ARM64_FLAG_Z] = tOut;
    next.flags[ARM64_FLAG_C] = tOut;
    next.flags[ARM64_FLAG_V] = tOut;
  }

  return { ok: true, state: next };
}

export function verifySideChannelArm64(
  insns: readonly DecodedInsn[],
  flowStates: readonly FlowState[],
  spec: RoutineSpec,
  contract: RoutineContract,
  hints: ProofHints | null,
  profile: LeafProfile,
  model: Arm64CtModelId = "aarch64-dit-v1",
  callOpts: SideChannelCallOptions | null = null,
): SideChannelResult {
  const secrets = spec.secrets ?? null;
  if (secrets === null) {
    return fail("prove-no-secrets-declared", null, "spec", "secrets", "spec.json has no secrets block");
  }
  if (insns.length === 0 || flowStates.length !== insns.length) {
    return fail("ct-unmodeled-insn", null, "decode", "empty", "missing AArch64 instructions or FlowStates");
  }

  const indexOf = new Map<number, number>();
  let byteLength = 0;
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i] as DecodedInsn;
    indexOf.set(ins.offset, i);
    const end = ins.offset + ins.length;
    if (end > byteLength) byteLength = end;
  }

  const expectedLatSha = latencyTableArm64Sha256(model);
  const expectedTransferSha = transferTablesArm64Sha256();
  const tailCallOffsets = new Set<number>();
  const verifiedDitCallees = new Set<number>();
  const callCtx = callOpts?.callCtx ?? null;
  if (callCtx !== null) {
    for (let i = 0; i < insns.length; i++) {
      const ins = insns[i] as DecodedInsn;
      const isDirectCall = ins.opName === "bl" && ins.branchTarget !== null;
      const isExternalTail =
        ins.opName === "b" && ins.branchTarget !== null && (ins.branchTarget < 0 || ins.branchTarget >= byteLength);
      if (isExternalTail) tailCallOffsets.add(ins.offset);
      if (isDirectCall || isExternalTail) {
        const kind: "call" | "tail-call" = isExternalTail ? "tail-call" : "call";
        const resolved = resolveCallTarget(ins, callCtx, kind, contract);
        if (resolved.ok) {
          const entryOffset = arm64CallEntryOffset(ins, callCtx, resolved.target);
          const summary = findArm64CalleeSummary(callOpts?.calleeSummaries, resolved.target.rangeId, entryOffset);
          const sumErr = validateArm64CalleeSummary(
            ins,
            resolved.target,
            summary,
            entryOffset,
            model,
            expectedLatSha,
            expectedTransferSha,
          );
          // Only callees independently proved CT under the exact same AArch64 DIT model and digests
          // are admitted as DIT-preserving external call/tail-call targets in `arm64-dit-check`.
          if (sumErr === null && ins.branchTarget !== null) {
            verifiedDitCallees.add(ins.branchTarget);
          }
        }
      }
    }
  }

  const certifiedJumpTables = callOpts?.certifiedJumpTables ?? null;
  const certifiedJtOffsets = new Set<number>();
  let cfgJumpTargets: Map<number, number[]> | null = null;
  if (certifiedJumpTables !== null && certifiedJumpTables.length > 0) {
    cfgJumpTargets = new Map<number, number[]>();
    for (let t = 0; t < certifiedJumpTables.length; t++) {
      const jt = certifiedJumpTables[t] as CertifiedJumpTable;
      certifiedJtOffsets.add(jt.jmpOffset);
      const srcIdx = indexOf.get(jt.jmpOffset);
      if (srcIdx === undefined) continue;
      const dstIndices: number[] = [];
      for (let d = 0; d < jt.targetOffsets.length; d++) {
        const dstIdx = indexOf.get(jt.targetOffsets[d] as number);
        if (dstIdx !== undefined) dstIndices.push(dstIdx);
      }
      cfgJumpTargets.set(srcIdx, dstIndices);
    }
  }

  // Statically discharge PSTATE.DIT preservation and CFG closure before taint fixpoint (`P3.2`).
  const ditCheck = checkDecodedArm64DitPreserved(insns, {
    flowStates,
    verifiedCallees: verifiedDitCallees.size > 0 ? verifiedDitCallees : undefined,
    certifiedJumpTables: certifiedJumpTables !== null && certifiedJumpTables.length > 0 ? certifiedJumpTables : undefined,
  });
  if (!ditCheck.ok) {
    const badInsn = insns.find((ins) => ins.offset === ditCheck.offset) ?? insns[0] ?? null;
    if (ditCheck.code === "dit-unclosed-cfg" && badInsn !== null) {
      if (badInsn.opName === "blr" || badInsn.opClass === "call_indirect") {
        return fail(
          "ct-call-unsupported",
          badInsn,
          "constant-time",
          badInsn.opName,
          `indirect calls ('${badInsn.opName}') inside secret-annotated AArch64 routines are not supported at offset 0x${badInsn.offset.toString(16)}`,
        );
      }
      const isDirectCall = badInsn.opName === "bl";
      const isExternalTail =
        badInsn.opName === "b" &&
        badInsn.branchTarget !== null &&
        (badInsn.branchTarget < 0 || badInsn.branchTarget >= byteLength);
      if (isDirectCall || isExternalTail) {
        if (callCtx === null) {
          return fail(
            "ct-call-unsupported",
            badInsn,
            "constant-time",
            isExternalTail ? "tail-call" : badInsn.opName,
            `${isExternalTail ? "tail calls" : "calls"} inside secret-annotated AArch64 routines require a verified CallContext and calleeSummaries at offset 0x${badInsn.offset.toString(16)}`,
          );
        }
        const kind: "call" | "tail-call" = isExternalTail ? "tail-call" : "call";
        const resolved = resolveCallTarget(badInsn, callCtx, kind, contract);
        if (!resolved.ok) {
          return fail("ct-callee-unverified", badInsn, "interprocedural", resolved.violation.code, resolved.violation.message);
        }
        const entryOffset = arm64CallEntryOffset(badInsn, callCtx, resolved.target);
        const summary = findArm64CalleeSummary(callOpts?.calleeSummaries, resolved.target.rangeId, entryOffset);
        const sumErr = validateArm64CalleeSummary(
          badInsn,
          resolved.target,
          summary,
          entryOffset,
          model,
          expectedLatSha,
          expectedTransferSha,
        );
        if (sumErr !== null) return sumErr;
      }
      if (badInsn.opName === "br" && !certifiedJtOffsets.has(badInsn.offset)) {
        return fail(
          "ct-indirect-branch-unsupported",
          badInsn,
          "constant-time",
          "br",
          `indirect branch 'br' requires a certified jump table at offset 0x${badInsn.offset.toString(16)}`,
        );
      }
    }
    return fail("ct-dit-not-preserved", badInsn, ditCheck.code, "dit", ditCheck.message);
  }

  // Cross-check hints.reg_bindings against contract.abi.params
  if (hints !== null) {
    for (let h = 0; h < hints.regBindings.length; h++) {
      const hBinding = hints.regBindings[h] as (typeof hints.regBindings)[number];
      const hBase = canonicalArm64RegBase(hBinding.reg);
      for (let i = 0; i < contract.abi.params.length; i++) {
        const cp = contract.abi.params[i] as (typeof contract.abi.params)[number];
        if (cp.name === hBinding.param && canonicalArm64RegBase(cp.reg) !== hBase) {
          return fail(
            "ct-binding-mismatch",
            insns[0] as DecodedInsn,
            "contract-binding",
            hBinding.param,
            `hints.reg_bindings['${hBinding.param}'] = '${hBinding.reg}' disagrees with contract.abi.params '${cp.reg}'`,
          );
        }
      }
    }
  }

  const entryFlow = flowStates[0] as FlowState;
  const maxStack = Math.max(profile.maxStackBytes, contract.abi.stack_bytes, spec.stackBytes);
  const byteBudget: ByteBudget = { allocated: 0, limit: MAX_TAINT_TOTAL_BYTES, exceeded: false };

  // Build region metadata from spec.params + entryFlow
  const regionsMeta: RegionMeta[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind !== "ptr") continue;
    if (p.abiReg === undefined) {
      return fail("ct-unmapped-secret-region", null, "entry-binding", p.name, `pointer parameter '${p.name}' has no contract ABI register`);
    }
    const gIdx = arm64GprIndex(arm64NormalizeReg(p.abiReg));
    const rv = gIdx >= 0 ? entryFlow.regs[gIdx] : undefined;
    if (rv === undefined || !isPtr(rv)) {
      return fail("ct-unmapped-secret-region", null, "entry-binding", p.name, `pointer parameter '${p.name}' (${p.abiReg}) has no entry pointer region in FlowState`);
    }
    const spanInfo = resolveCanonicalArm64RegionSpan(p);
    let spanParamRegIdx = -1;
    if (spanInfo.spanParam !== null) {
      for (let j = 0; j < spec.params.length; j++) {
        const sp = spec.params[j] as SpecParam;
        if (sp.name === spanInfo.spanParam && sp.kind === "int" && sp.abiReg !== undefined) {
          spanParamRegIdx = arm64GprIndex(arm64NormalizeReg(sp.abiReg));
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

  // Symmetric aliasing matrix strictly from contract.memory.disjoint_pairs (imported into spec.disjointPairs)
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

  // Initialize entry taint state
  const entry = allocZeroState(regionsMeta, byteBudget);
  if (byteBudget.exceeded) {
    return fail("ct-analysis-budget", insns[0] as DecodedInsn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(byteBudget.limit)} bytes)`);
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
      return fail("ct-unmapped-secret-region", insns[0] as DecodedInsn, "entry-binding", sp.name, `secret parameter '${sp.name}' has no contract ABI register`);
    }
    if (sp.scope === "value" || sp.scope === "both") {
      let paramWidth = 64;
      if (param.kind === "float") {
        paramWidth = param.sort === "vec4f" ? 128 : param.sort === "f32" ? 32 : 64;
      } else {
        for (let cj = 0; cj < contract.abi.params.length; cj++) {
          const cp = contract.abi.params[cj] as (typeof contract.abi.params)[number];
          if (cp.name === sp.name && cp.kind === "vec4f") {
            paramWidth = 128;
            break;
          }
        }
      }
      writeRegTaint(entry, param.abiReg, paramWidth, 1, false);
    }
    if (sp.scope === "pointee" || sp.scope === "both") {
      const rIdx = findRegionIndexByParam(regionsMeta, sp.name);
      if (rIdx < 0) {
        return fail("ct-unmapped-secret-region", insns[0] as DecodedInsn, "entry-binding", sp.name, `secret pointee parameter '${sp.name}' has no entry region in FlowState`);
      }
      const row = aliasMatrix[rIdx] as readonly boolean[];
      for (let j = 0; j < regionsMeta.length; j++) {
        if (row[j] !== true) continue;
        entry.regions[j] = 1;
        entry.regionMaps[j] = UNIFORM_REGION_TAINT;
      }
    }
  }

  // Build CFG + RPO (including verified tail-call offsets and certified jump-table targets)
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

  // RPO fixpoint
  const inStates: Arm64TaintState[] = [];
  const hasInState: boolean[] = [];
  for (let i = 0; i < insns.length; i++) {
    inStates.push(i === 0 ? entry : allocZeroState(regionsMeta, byteBudget));
    hasInState.push(i === 0);
  }
  if (byteBudget.exceeded) {
    return fail("ct-analysis-budget", insns[0] as DecodedInsn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(byteBudget.limit)} bytes)`);
  }

  const maxSteps = Math.min(1_000_000, Math.max(4096, insns.length * MAX_RPO_PASSES));
  let totalSteps = 0;
  let converged = false;

  for (let pass = 0; pass < MAX_RPO_PASSES; pass++) {
    let changed = false;
    for (let r = 0; r < rpo.length; r++) {
      const idx = rpo[r] as number;
      if (hasInState[idx] !== true) continue;
      totalSteps += 1;
      if (totalSteps > maxSteps) {
        return fail("ct-analysis-budget", insns[idx] as DecodedInsn, "taint-fixpoint", "steps:" + String(totalSteps), `AArch64 taint fixpoint exceeded step budget (${String(maxSteps)})`);
      }
      const insn = insns[idx] as DecodedInsn;
      const fs = flowStates[idx] as FlowState;
      const stepRes = stepArm64Insn(
        inStates[idx] as Arm64TaintState,
        insn,
        fs,
        model,
        maxStack,
        regionsMeta,
        aliasMatrix,
        false,
        byteBudget,
        contract,
        callOpts,
        tailCallOffsets,
        certifiedJtOffsets,
        expectedLatSha,
        expectedTransferSha,
        null,
      );
      if (!stepRes.ok) return stepRes;
      const succs = cfg.succ[idx] as number[];
      for (let s = 0; s < succs.length; s++) {
        const sIdx = succs[s] as number;
        if (hasInState[sIdx] !== true) {
          inStates[sIdx] = cloneState(stepRes.state, byteBudget);
          hasInState[sIdx] = true;
          changed = true;
        } else if (joinStateInto(inStates[sIdx] as Arm64TaintState, stepRes.state, maxStack, regionsMeta, byteBudget)) {
          changed = true;
        }
        if (byteBudget.exceeded) {
          return fail("ct-analysis-budget", insn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(byteBudget.limit)} bytes)`);
        }
      }
    }
    if (!changed) {
      converged = true;
      break;
    }
  }

  if (!converged) {
    return fail("ct-analysis-budget", insns[0] as DecodedInsn, "taint-fixpoint", "passes:" + String(MAX_RPO_PASSES), `AArch64 taint fixpoint did not converge within ${String(MAX_RPO_PASSES)} passes`);
  }

  // Preserved sets from contract.abi.preserves
  // On AAPCS64, only x19..x30 and the LOW 64 bits of v8..v15 (d8..d15) are callee-saved!
  const preservedGprs = new Set<number>();
  const preservedVecLo64 = new Set<number>();
  for (let i = 0; i < contract.abi.preserves.length; i++) {
    const pr = (contract.abi.preserves[i] as string).toLowerCase();
    const g = parseArm64Gpr(pr);
    if (g >= 0) preservedGprs.add(g);
    const v = parseArm64Vec(pr, 64);
    if (v !== null && v.idx >= 8 && v.idx <= 15) preservedVecLo64.add(v.idx);
  }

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

  // Final deterministic pass: enforce constant-time checks and return-site erasure
  for (let idx = 0; idx < insns.length; idx++) {
    if (!reachable[idx] || hasInState[idx] !== true) continue;
    const insn = insns[idx] as DecodedInsn;
    const fs = flowStates[idx] as FlowState;
    const checked = stepArm64Insn(
      inStates[idx] as Arm64TaintState,
      insn,
      fs,
      model,
      maxStack,
      regionsMeta,
      aliasMatrix,
      true,
      byteBudget,
      contract,
      callOpts,
      tailCallOffsets,
      certifiedJtOffsets,
      expectedLatSha,
      expectedTransferSha,
      declassified,
    );
    if (!checked.ok) return checked;

    const isTailExit = insn.opName === "b" && tailCallOffsets.has(insn.offset);
    if (insn.opName === "ret" || insn.opName === "retaa" || insn.opName === "retab" || isTailExit) {
      const st = checked.state;

      // 1. Return registers classification and declared return-lane exemption
      const allowedRetGprLanes = new Uint8Array(NUM_GPRS);
      const allowedRetVecMask = new Uint8Array(NUM_VECS);
      for (let r = 0; r < contract.abi.returns.length; r++) {
        const cr = contract.abi.returns[r] as (typeof contract.abi.returns)[number];
        let specRet: SpecResult | null = null;
        for (let srIdx = 0; srIdx < spec.returns.length; srIdx++) {
          if ((spec.returns[srIdx] as SpecResult).name === cr.name) {
            specRet = spec.returns[srIdx] as SpecResult;
            break;
          }
        }
        if (specRet === null && r < spec.returns.length) {
          specRet = spec.returns[r] as SpecResult;
        }
        const retName = specRet !== null ? specRet.name : cr.name;
        const cls = lookupReturnClassification(secrets, retName).classification;
        const crWidth =
          cr.kind === "int" ? cr.width : cr.kind === "f32" ? 32 : cr.kind === "f64" ? 64 : cr.kind === "vec4f" ? 128 : 64;
        const gIdx = parseArm64Gpr(cr.reg);
        if (gIdx >= 0) {
          const declaredWidth = Math.min(crWidth, sortWidthBits(specRet?.sort));
          const retLanes = widthToArm64GprLanes(declaredWidth);
          if (cls === "public") {
            if (((st.gpr[gIdx] as number) & retLanes) !== 0) {
              return fail("ct-secret-return-leak", insn, "secret-erasure", cr.reg, `public return '${retName}' (${cr.reg}) holds secret taint on return at offset 0x${insn.offset.toString(16)}`);
            }
          } else {
            allowedRetGprLanes[gIdx] = (allowedRetGprLanes[gIdx] as number) | retLanes;
          }
          continue;
        }
        const vParsed = parseArm64Vec(cr.reg, crWidth);
        if (vParsed !== null) {
          const vMask = vParsed.is128 ? 3 : 1;
          const lo = st.vec[vParsed.idx * VEC_LANES] as number;
          const hi = vParsed.is128 ? (st.vec[vParsed.idx * VEC_LANES + 1] as number) : 0;
          if (cls === "public") {
            if ((lo | hi) !== 0) {
              return fail("ct-secret-return-leak", insn, "secret-erasure", cr.reg, `public return '${retName}' (${cr.reg}) holds secret taint on return at offset 0x${insn.offset.toString(16)}`);
            }
          } else {
            allowedRetVecMask[vParsed.idx] = (allowedRetVecMask[vParsed.idx] as number) | vMask;
          }
        }
      }

      // 2. All 31 GPRs x0..x30: exempt untouched preserved GPRs and ONLY declared return lanes
      for (let g = 0; g < NUM_GPRS; g++) {
        if (preservedGprs.has(g) && fs.written[g] === false) continue;
        const disallowed = (st.gpr[g] as number) & (~(allowedRetGprLanes[g] as number) & GPR_LANE_FULL64);
        if (disallowed !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            insn,
            "secret-erasure",
            `x${String(g)}:${formatArm64GprLanes(disallowed)}`,
            `register x${String(g)} retains secret taint in ${formatArm64GprLanes(disallowed)} on return at offset 0x${insn.offset.toString(16)}`,
          );
        }
      }

      // 3. NEON vectors v0..v31: low 64 bits (unless preserved d8..d15 or allowed return lane) + high 64 bits (ALWAYS erased unless allowed 128-bit return!)
      for (let v = 0; v < NUM_VECS; v++) {
        const allowMask = allowedRetVecMask[v] as number;
        const lo = st.vec[v * VEC_LANES] as number;
        const hi = st.vec[v * VEC_LANES + 1] as number;
        if (lo !== 0 && !preservedVecLo64.has(v) && (allowMask & 1) === 0) {
          return fail("ct-secret-reg-not-erased", insn, "secret-erasure", `v${String(v)}:bits[0..63]`, `vector register v${String(v)} low 64 bits retain secret taint on return at offset 0x${insn.offset.toString(16)}`);
        }
        if (hi !== 0 && (allowMask & 2) === 0) {
          return fail("ct-secret-reg-not-erased", insn, "secret-erasure", `v${String(v)}:bits[64..127]`, `vector register v${String(v)} upper 64 bits (caller-saved under AAPCS64) retain secret taint on return at offset 0x${insn.offset.toString(16)}`);
        }
      }

      // 4. All 4 NZCV PSTATE flags and sticky FPSR.QC saturation bit must be Public
      for (let f = 0; f < ARM64_FLAG_COUNT; f++) {
        if ((st.flags[f] as number) !== 0) {
          const fname = ARM64_FLAG_NAMES[f] as string;
          return fail("ct-secret-flag-not-erased", insn, "secret-erasure", fname, `PSTATE flag '${fname}' retains secret taint on return at offset 0x${insn.offset.toString(16)}`);
        }
      }
      if (st.fpsrQc !== 0) {
        return fail("ct-secret-flag-not-erased", insn, "secret-erasure", "fpsr.qc", `sticky saturation flag 'FPSR.QC' retains secret taint on return at offset 0x${insn.offset.toString(16)}`);
      }

      // 5. All stack frame bytes must be Public
      if (st.stack.length > 0) {
        for (let b = 0; b < st.stack.length; b++) {
          if ((st.stack[b] as number) !== 0) {
            return fail("ct-secret-stack-not-erased", insn, "secret-erasure", `stack[depth=${String(b + 1)}]`, `stack byte at depth ${String(b + 1)} retains secret taint on return at offset 0x${insn.offset.toString(16)}`);
          }
        }
      }

      // 6. Writable parameter memory regions via symbolic byte-interval coverage
      for (let r = 0; r < regionsMeta.length; r++) {
        const meta = regionsMeta[r] as RegionMeta;
        if (!meta.writable) continue;
        const rmap = st.regionMaps[r] as RegionTaintMap;
        if (!regionTaintIsDirty(rmap)) continue;
        if (rmap.uniform) {
          if (!byteSpanCoversFullParam(meta, secrets.outputs, secrets.erase.memory)) {
            return fail("ct-secret-mem-not-erased", insn, "secret-erasure", `region:${meta.paramName}`, `writable parameter '${meta.paramName}' retains secret taint and is not fully covered by secrets.outputs and secrets.erase.memory at offset 0x${insn.offset.toString(16)}`);
          }
          continue;
        }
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
          return fail("ct-secret-mem-not-erased", insn, "secret-erasure", `${meta.paramName}[${String(uncovered)}]`, `writable parameter '${meta.paramName}' byte ${String(uncovered)} retains secret taint and is neither declared in secrets.outputs nor in secrets.erase.memory at offset 0x${insn.offset.toString(16)}`);
        }
      }
    }
  }

  return {
    ok: true,
    model,
    assumedCpuFeature: assumedCpuFeatureForArm64Model(model),
    cpuTimingModeAttested: false,
    latencyTableSha256: latencyTableArm64Sha256(model),
    transferTablesSha256: transferTablesArm64Sha256(),
    declassified,
    erasedRegsChecked: NUM_GPRS + NUM_VECS * VEC_LANES + ARM64_FLAG_COUNT,
    erasedStackBytes: maxStack,
    erasedMemorySpans: tier2Obligations.length,
    tier2EraseObligations: tier2Obligations,
  };
}
