/**
 * x86-64 constant-time and secret-erasure taint verifier.
 *
 * Consumes the exact `DecodedInsn[]` and `FlowState[]` returned by `verifyLeafWithStates`
 * and runs a monotone two-point lattice (`0 = Public < 1 = Secret`) fixpoint in reverse
 * post-order over `buildCfg(insns)`.
 */
import type { DecodedInsn, MemAccess } from "../../../arch/insn.ts";
import type { RoutineContract } from "../../../catalog/schema.ts";
import { buildCfg } from "../../../verify/cfg.ts";
import {
  frameAccessRange,
  isInt,
  isPtr,
  ptrBases,
  type FlowState,
  type PtrVal,
} from "../../../verify/domain.ts";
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
  isPartialLane0VectorWrite,
  latencyTableSha256,
  lookupX64FlagSpec,
  lookupX64ImplicitSpec,
  lookupX64Latency,
  transferTablesSha256,
} from "./tables-x64.ts";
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
  type CtModelId,
  type DeclassifiedEntry,
  type SideChannelResult,
  type SideChannelViolation,
  type Tier2EraseObligation,
} from "./types.ts";

const MAX_RPO_PASSES = 64;
const MAX_FIXED_REGION_BYTES = 4096;
const GPR_COUNT = 16;
const VEC_COUNT = 32;
const KMASK_COUNT = 8;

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
};

type TaintState = {
  gpr: Uint8Array;
  vec: Uint8Array;
  kmask: Uint8Array;
  flags: Uint8Array;
  stack: Uint8Array;
  regions: Uint8Array;
  regionBytes: Uint8Array[];
  regionHasBytes: boolean[];
};

function allocTaintState(maxStack: number, regionsMeta: readonly RegionMeta[]): TaintState {
  const regionBytes: Uint8Array[] = [];
  const regionHasBytes: boolean[] = [];
  for (let i = 0; i < regionsMeta.length; i++) {
    const m = regionsMeta[i] as RegionMeta;
    if (m.fixedSpan !== null && m.fixedSpan <= MAX_FIXED_REGION_BYTES) {
      regionBytes.push(new Uint8Array(m.fixedSpan));
      regionHasBytes.push(true);
    } else {
      regionBytes.push(new Uint8Array(0));
      regionHasBytes.push(false);
    }
  }
  return {
    gpr: new Uint8Array(GPR_COUNT),
    vec: new Uint8Array(VEC_COUNT),
    kmask: new Uint8Array(KMASK_COUNT),
    flags: new Uint8Array(FLAG_COUNT),
    stack: new Uint8Array(maxStack),
    regions: new Uint8Array(regionsMeta.length),
    regionBytes,
    regionHasBytes,
  };
}

function cloneU8(src: Uint8Array): Uint8Array {
  const out = new Uint8Array(src.length);
  for (let i = 0; i < src.length; i++) {
    out[i] = src[i] as number;
  }
  return out;
}

function cloneTaintState(src: TaintState): TaintState {
  const rb: Uint8Array[] = [];
  const rhb: boolean[] = [];
  for (let i = 0; i < src.regionBytes.length; i++) {
    rb.push(cloneU8(src.regionBytes[i] as Uint8Array));
    rhb.push(src.regionHasBytes[i] === true);
  }
  return {
    gpr: cloneU8(src.gpr),
    vec: cloneU8(src.vec),
    kmask: cloneU8(src.kmask),
    flags: cloneU8(src.flags),
    stack: cloneU8(src.stack),
    regions: cloneU8(src.regions),
    regionBytes: rb,
    regionHasBytes: rhb,
  };
}

function joinTaintInto(dst: TaintState, src: TaintState): boolean {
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
  for (let i = 0; i < dst.stack.length; i++) {
    const n = (dst.stack[i] as number) | (src.stack[i] as number);
    if (n !== dst.stack[i]) { dst.stack[i] = n; changed = true; }
  }
  for (let i = 0; i < dst.regions.length; i++) {
    const n = (dst.regions[i] as number) | (src.regions[i] as number);
    if (n !== dst.regions[i]) { dst.regions[i] = n; changed = true; }
  }
  for (let i = 0; i < dst.regionBytes.length; i++) {
    if (dst.regionHasBytes[i] === true && src.regionHasBytes[i] === true) {
      const da = dst.regionBytes[i] as Uint8Array;
      const sa = src.regionBytes[i] as Uint8Array;
      for (let j = 0; j < da.length; j++) {
        const n = (da[j] as number) | (sa[j] as number);
        if (n !== da[j]) { da[j] = n; changed = true; }
      }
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
    op === "pxor" || op === "xorps" || op === "pandn" ||
    op === "psubb" || op === "psubw" || op === "psubd" || op === "psubq"
  ) {
    return insn.dstReg !== null && insn.srcReg !== null && insn.dstReg === insn.srcReg;
  }
  if (
    op === "vpxor" || op === "vpxord" || op === "vpxorq" ||
    op === "vpandn" || op === "vpandnd" || op === "vpandnq" ||
    op === "vpsubb"
  ) {
    for (let i = 0; i < insn.readsRegs.length; i++) {
      if (parseKmaskReg(insn.readsRegs[i] as string) >= 0) return false;
    }
    return insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null && insn.srcReg === insn.srcReg2;
  }
  if (op === "kxorb" || op === "kxorw" || op === "kxord" || op === "kxorq") {
    return insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null && insn.srcReg === insn.srcReg2;
  }
  return false;
}

function checkMemAddrPublic(st: TaintState, insn: DecodedInsn, access: MemAccess): SideChannelViolation | null {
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

  // If unambiguous single fixed-span region with singleton offset and no tainted distinct alias, read exact bytes.
  if (bases.length === 1) {
    const rIdx = findRegionIndexById(regionsMeta, bases[0] as string);
    if (rIdx >= 0 && st.regionHasBytes[rIdx] === true) {
      const byteArr = st.regionBytes[rIdx] as Uint8Array;
      const off = resolveAccessOffset(flowState, val, access);
      if (off !== null && off + access.width <= byteArr.length) {
        let otherAliasSecret = false;
        const row = aliasMatrix[rIdx] as readonly boolean[];
        for (let j = 0; j < regionsMeta.length; j++) {
          if (j !== rIdx && row[j] === true && (st.regions[j] as number) !== 0) {
            otherAliasSecret = true;
            break;
          }
        }
        if (!otherAliasSecret) {
          for (let b = off; b < off + access.width; b++) {
            if ((byteArr[b] as number) !== 0) return 1;
          }
          return 0;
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
): void {
  if (access.ripRelative || access.base === null) return;
  const normBase = normalizeReg(access.base);
  if (normBase === "rsp") {
    const range = frameAccessRange(flowState.frame, access.disp, access.width);
    for (let d = range.lo; d <= range.hi; d++) {
      if (d >= 1 && d <= st.stack.length) {
        st.stack[d - 1] = taint;
      }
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
        st.regions[j] = 1;
        if (st.regionHasBytes[j] === true) {
          const byteArr = st.regionBytes[j] as Uint8Array;
          const off = bases.length === 1 && j === rIdx ? resolveAccessOffset(flowState, val, access) : null;
          if (off !== null && off + access.width <= byteArr.length) {
            for (let b = off; b < off + access.width; b++) byteArr[b] = 1;
          } else {
            for (let b = 0; b < byteArr.length; b++) byteArr[b] = 1;
          }
        }
      }
    }
    return;
  }

  // Public store: exact strong update only for single unambiguous fixed-span region, singleton offset, no secret alias.
  if (bases.length === 1) {
    const rIdx = findRegionIndexById(regionsMeta, bases[0] as string);
    if (rIdx >= 0 && st.regionHasBytes[rIdx] === true) {
      const byteArr = st.regionBytes[rIdx] as Uint8Array;
      const off = resolveAccessOffset(flowState, val, access);
      if (off !== null && off + access.width <= byteArr.length) {
        let otherAliasSecret = false;
        const row = aliasMatrix[rIdx] as readonly boolean[];
        for (let j = 0; j < regionsMeta.length; j++) {
          if (j !== rIdx && row[j] === true && (st.regions[j] as number) !== 0) {
            otherAliasSecret = true;
            break;
          }
        }
        if (!otherAliasSecret) {
          for (let b = off; b < off + access.width; b++) byteArr[b] = 0;
          let any = 0;
          for (let b = 0; b < byteArr.length; b++) {
            if ((byteArr[b] as number) !== 0) { any = 1; break; }
          }
          st.regions[rIdx] = any;
        }
      }
    }
  }
}

type StepOutcome = { ok: true; next: TaintState } | SideChannelViolation;

function stepTaintInsn(
  pre: TaintState,
  insn: DecodedInsn,
  flowState: FlowState,
  model: CtModelId,
  regionsMeta: readonly RegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  enforceCt: boolean,
): StepOutcome {
  if (insn.opClass === "call") {
    return fail("ct-call-unsupported", insn, "constant-time", "call", `calls inside secret-annotated routines are not yet supported at 0x${insn.offset.toString(16)}`);
  }
  if (insn.opClass === "jmp_indirect") {
    return fail("ct-indirect-branch-unsupported", insn, "constant-time", "jmp_indirect", `indirect jumps inside secret-annotated routines are not yet supported at 0x${insn.offset.toString(16)}`);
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

  const next = cloneTaintState(pre);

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
    if (reg === undefined) {
      return fail("ct-unmodeled-insn", insn, "taint-transfer", "push", `push missing source register at 0x${insn.offset.toString(16)}`);
    }
    const t = readAnyRegTaint(pre, reg);
    const newRspOffset = flowState.frame.rspOffset + 8;
    for (let d = newRspOffset - 7; d <= newRspOffset; d++) {
      if (d >= 1 && d <= next.stack.length) next.stack[d - 1] = t;
    }
    return { ok: true, next };
  }
  if (insn.opName === "pop") {
    if (insn.dstReg === null) {
      return fail("ct-unmodeled-insn", insn, "taint-transfer", "pop", `pop missing dstReg at 0x${insn.offset.toString(16)}`);
    }
    let t = 0;
    const oldRspOffset = flowState.frame.rspOffset;
    for (let d = oldRspOffset - 7; d <= oldRspOffset; d++) {
      if (d >= 1 && d <= pre.stack.length && (pre.stack[d - 1] as number) !== 0) {
        t = 1;
        break;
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
      writeMemTaint(next, flowState, m, tReg, regionsMeta, aliasMatrix);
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

  // Check fixed_public_ctrl (cl shift/rotate, bmi bextr/bzhi)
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
      // Control operand is readsRegs[0] (vvvv)
      const ctrl = insn.readsRegs.length > 0 ? (insn.readsRegs[0] as string) : null;
      if (ctrl === null || readGprTaint(pre, ctrl) !== 0) {
        return fail(
          "ct-secret-var-latency",
          insn,
          "constant-time",
          insn.opName + ":ctrl",
          `BMI instruction '${insn.opName}' uses secret control operand at 0x${insn.offset.toString(16)}`,
        );
      }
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
        insn.opName === "add" || insn.opName === "sub" || insn.opName === "and" ||
        insn.opName === "or" || insn.opName === "xor" || insn.opName === "cmp" ||
        insn.opName === "test" || insn.opName === "inc" || insn.opName === "dec" ||
        insn.opName === "neg" || insn.opName === "not" || insn.opName === "shl" ||
        insn.opName === "shr" || insn.opName === "sar" || insn.opName === "rol" ||
        insn.opName === "ror" || insn.opName === "bsf" || insn.opName === "bsr" ||
        (insn.opName === "imul" && insn.immediate === null) ||
        insn.opClass.startsWith("sse_");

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
        if ((insn.opClass === "shift" || insn.opClass === "rotate") && insn.immediate === null) {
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
  if (insn.opName !== "cmp" && insn.opName !== "test" && insn.opName !== "ucomiss" && insn.opName !== "comiss" && !insn.opName.startsWith("kortest")) {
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
          writeMemTaint(next, flowState, m, tIn, regionsMeta, aliasMatrix);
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

function byteCoveredBySpans(
  paramName: string,
  byteIdx: number,
  outputs: readonly SpecSecretOutput[],
  erases: readonly SpecSecretEraseMemory[],
): boolean {
  for (let i = 0; i < outputs.length; i++) {
    const o = outputs[i] as SpecSecretOutput;
    if (o.ptr === paramName && o.offBytes.kind === "const" && o.lenBytes.kind === "const") {
      if (byteIdx >= o.offBytes.value && byteIdx < o.offBytes.value + o.lenBytes.value) return true;
    }
  }
  for (let i = 0; i < erases.length; i++) {
    const e = erases[i] as SpecSecretEraseMemory;
    if (e.ptr === paramName && e.offBytes.kind === "const" && e.lenBytes.kind === "const") {
      if (byteIdx >= e.offBytes.value && byteIdx < e.offBytes.value + e.lenBytes.value) return true;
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
): SideChannelResult {
  const secrets = spec.secrets ?? null;
  if (secrets === null) {
    return fail("prove-no-secrets-declared", null, "spec", "secrets", "spec.json has no secrets block");
  }
  if (insns.length === 0 || flowStates.length !== insns.length) {
    return fail("ct-unmodeled-insn", null, "entry-binding", "empty", "missing verified instructions or flow states");
  }

  const entryFlow = flowStates[0] as FlowState;
  const maxStack = profile.maxFrameBytes + profile.redZoneBytes;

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
    regionsMeta.push({
      regionId: rv.base,
      paramName: p.name,
      writable: p.access !== "read",
      fixedSpan: p.fixedSpan,
      spanParam: p.spanParam,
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

  // Initialize entry taint state
  const entryTaint = allocTaintState(maxStack, regionsMeta);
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
        if (entryTaint.regionHasBytes[j] === true) {
          const byteArr = entryTaint.regionBytes[j] as Uint8Array;
          for (let b = 0; b < byteArr.length; b++) byteArr[b] = 1;
        }
      }
    }
  }

  // Build CFG and RPO order
  const indexOf = new Map<number, number>();
  let byteLength = 0;
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i] as DecodedInsn;
    indexOf.set(ins.offset, i);
    const end = ins.offset + ins.length;
    if (end > byteLength) byteLength = end;
  }
  const cfgRes = buildCfg(insns, indexOf, byteLength);
  if (!cfgRes.ok) {
    return fail("ct-unmodeled-insn", insns[0] as DecodedInsn, "cfg", cfgRes.violation.code, cfgRes.violation.message);
  }
  const cfg = cfgRes.cfg;
  const { reachable, rpo } = computeRpo(cfg.succ, insns.length);

  const inStates: TaintState[] = [];
  const hasInState: boolean[] = [];
  for (let i = 0; i < insns.length; i++) {
    inStates.push(i === 0 ? entryTaint : allocTaintState(maxStack, regionsMeta));
    hasInState.push(i === 0);
  }

  const maxSteps = Math.min(1_000_000, Math.max(4096, insns.length * MAX_RPO_PASSES));
  let totalSteps = 0;
  let converged = false;

  for (let pass = 0; pass < MAX_RPO_PASSES; pass++) {
    let changed = false;
    for (let ri = 0; ri < rpo.length; ri++) {
      const idx = rpo[ri] as number;
      if (hasInState[idx] !== true) continue;
      const stIn = inStates[idx] as TaintState;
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
      );
      if (!stepRes.ok) return stepRes;
      const succs = cfg.succ[idx] as readonly number[];
      for (let s = 0; s < succs.length; s++) {
        const succ = succs[s] as number;
        if (hasInState[succ] !== true) {
          inStates[succ] = cloneTaintState(stepRes.next);
          hasInState[succ] = true;
          changed = true;
        } else if (joinTaintInto(inStates[succ] as TaintState, stepRes.next)) {
          changed = true;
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
    if (hasInState[idx] !== true) continue;
    const stIn = inStates[idx] as TaintState;
    const insn = insns[idx] as DecodedInsn;
    const fState = flowStates[idx] as FlowState;

    const checked = stepTaintInsn(stIn, insn, fState, model, regionsMeta, aliasMatrix, true);
    if (!checked.ok) return checked;

    if (fState.frame.frameAlloc > maxErasedStackDepth) {
      maxErasedStackDepth = fState.frame.frameAlloc;
    }

    if (insn.opName === "ret") {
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
            if ((stIn.flags[fIdx] as number) !== 0) {
              return fail(
                "ct-secret-return-leak",
                insn,
                "secret-erasure",
                "flag:" + loc,
                `public return '${ret.name}' in flag '${loc}' holds secret taint at 0x${insn.offset.toString(16)}`,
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
          if (((stIn.gpr[gIdx] as number) & retLanes) !== 0) {
            return fail(
              "ct-secret-return-leak",
              insn,
              "secret-erasure",
              "reg:" + (REG64[gIdx] as string),
              `public return '${ret.name}' in '${loc}' holds secret taint at 0x${insn.offset.toString(16)}`,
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
        const disallowed = (stIn.gpr[g] as number) & (~(allowedRetGprLanes[g] as number) & 0xf);
        if (disallowed !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            insn,
            "secret-erasure",
            regName + ":" + formatLaneRange(disallowed),
            `register '${regName}' retains secret taint in ${formatLaneRange(disallowed)} at ret (0x${insn.offset.toString(16)})`,
          );
        }
      }

      // 3. Check all 32 vector registers and all 8 mask registers
      for (let v = 0; v < VEC_COUNT; v++) {
        const vm = stIn.vec[v] as number;
        if (vm !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            insn,
            "secret-erasure",
            "zmm" + String(v) + ":" + formatVecLaneRange(vm),
            `vector register 'zmm${String(v)}' retains secret taint in ${formatVecLaneRange(vm)} at ret (0x${insn.offset.toString(16)})`,
          );
        }
      }
      for (let k = 0; k < KMASK_COUNT; k++) {
        if ((stIn.kmask[k] as number) !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            insn,
            "secret-erasure",
            "k" + String(k),
            `mask register 'k${String(k)}' retains secret taint at ret (0x${insn.offset.toString(16)})`,
          );
        }
      }

      // 4. Check all 6 status flags
      if (!preservedFlags) {
        const dirtyFlags: string[] = [];
        for (let f = 0; f < FLAG_COUNT; f++) {
          if ((allowedRetFlags[f] as number) === 0 && (stIn.flags[f] as number) !== 0) {
            dirtyFlags.push(FLAG_NAMES[f] as string);
          }
        }
        if (dirtyFlags.length > 0) {
          return fail(
            "ct-secret-flag-not-erased",
            insn,
            "secret-erasure",
            "flags:" + dirtyFlags.join(","),
            `status flag(s) [${dirtyFlags.join(", ")}] retain secret taint at ret (0x${insn.offset.toString(16)})`,
          );
        }
      }

      // 5. Check private stack and red-zone bytes (report exact lowest tainted [lo, hi] depth range)
      let firstDirty = -1;
      let lastDirty = -1;
      for (let d = 1; d <= stIn.stack.length; d++) {
        if ((stIn.stack[d - 1] as number) !== 0) {
          if (firstDirty < 0) firstDirty = d;
          lastDirty = d;
        } else if (firstDirty >= 0) {
          break;
        }
      }
      if (firstDirty >= 0) {
        return fail(
          "ct-secret-stack-not-erased",
          insn,
          "secret-erasure",
          "stack_depth:[" + String(firstDirty) + ".." + String(lastDirty) + "]",
          `private stack/red-zone depth [${String(firstDirty)}..${String(lastDirty)}] below entry rsp retains secret taint at ret (0x${insn.offset.toString(16)})`,
        );
      }

      // 6. Check writable parameter memory regions (per-byte for fixed spans, full-span coverage for coarse regions)
      for (let r = 0; r < regionsMeta.length; r++) {
        const meta = regionsMeta[r] as RegionMeta;
        if (!meta.writable) continue;
        if ((stIn.regions[r] as number) === 0) continue;
        if (stIn.regionHasBytes[r] === true) {
          const byteArr = stIn.regionBytes[r] as Uint8Array;
          for (let b = 0; b < byteArr.length; b++) {
            if ((byteArr[b] as number) !== 0 && !byteCoveredBySpans(meta.paramName, b, secrets.outputs, secrets.erase.memory)) {
              return fail(
                "ct-secret-mem-not-erased",
                insn,
                "secret-erasure",
                meta.paramName + "[" + String(b) + "]",
                `writable parameter '${meta.paramName}' retains secret taint at byte offset ${String(b)} outside secrets.outputs and secrets.erase.memory at ret (0x${insn.offset.toString(16)})`,
              );
            }
          }
        } else {
          if (!byteSpanCoversFullParam(meta, secrets.outputs, secrets.erase.memory)) {
            return fail(
              "ct-secret-mem-not-erased",
              insn,
              "secret-erasure",
              "region:" + meta.paramName,
              `writable parameter '${meta.paramName}' retains secret taint and is not fully covered by secrets.outputs and secrets.erase.memory at ret (0x${insn.offset.toString(16)})`,
            );
          }
        }
      }
    }
  }

  return {
    ok: true,
    model,
    assumedCpuFeature: assumedCpuFeatureForModel(model),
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
