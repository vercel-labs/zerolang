/**
 * Contract-parameterized static verifier for catalog bundles (`zero catalog verify --dir`).
 *
 * Verifies a catalog bundle against its own `contract.json`:
 *   1. Content-addressed bundle integrity (`validateBundleDir`) plus `x86_64/code.hex` parity.
 *   2. Instruction decoding (`decodeLeaf`) and ISA profile verdict (`profileVerdictFor`).
 *   3. Independent in-process second-decoder cross-check (`crossCheck` / `builtin-x64`).
 *   4. Reducible CFG, entry-offset boundaries, zero external calls, and monotone loop termination.
 *   5. Multi-region memory provenance, read/write permissions, fail-closed span bounds
 *      (including indexed and offset accesses), aligned local stack frames, callee-saved
 *      balance, GPR + XMM + flags clobber/preserve compliance, and return postconditions.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import {
  DEFAULT_ARCH,
  archById,
  archGprIndex,
  archNormalizeReg,
  type ArchDescriptor,
} from "../arch/descriptor.ts";
import {
  crossCheckForArch,
  decodeForArch,
  profileVerdictForArch,
} from "../arch/dispatch.ts";
import type { Arm64OperandModifier, DecodedInsn } from "../arch/insn.ts";
import { buildCfg, dominates, type Cfg, type NaturalLoop } from "../verify/cfg.ts";
import { limitValue } from "../verify/contract-check.ts";
import { MAX_TRACKED, WIDEN_CAP } from "../verify/domain.ts";
import { LEAF_PROFILE, SIMD_PROFILE, type LeafProfile } from "../verify/isa-profile.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import { negateCondition } from "../verify/transfer.ts";
import { arm64AluBound, arm64ModifierBound } from "./alu.ts";
import { runPublicCases, type CaseReport } from "./execute.ts";
import { parseJson } from "./json.ts";
import { validateContract, type ContractReturn, type RoutineContract, type SpanExpr } from "./schema.ts";
import { readContainedRegularFile, resolveSealedRoutinePaths, sha256Buffer, validateBundleDir } from "./validate.ts";

export type CatalogVerifyFacts = {
  bytes: number;
  instructions: number;
  loops: number;
  stackBytes: number;
  isaProfile: string;
  verificationMode: string;
  oracleName: string;
};

export type CatalogVerifyReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  offset: number | null;
  bytesHex: string | null;
  facts: CatalogVerifyFacts | null;
  /**
   * The bundle's public cases, run in the isolated guest. Absent when the static checks
   * refused the bundle, because then no case ran.
   */
  cases?: CaseReport;
};

type CatWalk = {
  reg: string;
  scale: number;
  sum: number;
};

type PtrRegVal = {
  tag: "ptr";
  paramReg: string;
  regions: readonly string[];
  access: "read" | "write" | "readwrite";
  fixedSpan: number | null;
  spanParamReg: string | null;
  spanScale: number;
  spanMin: number;
  offLo: number | null;
  offHi: number | null;
  /** Proven upper bound on `off - span` (negative means at least `-maxOffMinusSpan` bytes remain). */
  maxOffMinusSpan: number | null;
  nullable: boolean;
  walks: CatWalk[];
};

type IntRegVal = {
  tag: "int";
  lo: number;
  hi: number;
  /** Register whose entry value bounds this value: `val <= param(relReg) + relMaxOff`. */
  relReg: string | null;
  relMaxOff: number | null;
  /** Proven power-of-two divisor (1, 2, 4, 8, 16, 32, or 64). */
  align: number;
  /** Parameter register whose entry value this register is proven equal to, or null. */
  exactParam: string | null;
};

type SavedRegVal = {
  tag: "saved";
  origReg: string;
};

type OtherRegVal = {
  tag: "other";
};

type CatRegVal = PtrRegVal | IntRegVal | SavedRegVal | OtherRegVal;

type SavedSlot = {
  reg: string;
  val: CatRegVal;
};

type CatFlagFact =
  | { kind: "cmp"; width: number; lhsReg: string; lhsSub: string | null; rhsReg: string | null; rhsSub: string | null; rhsImm: number | null }
  | { kind: "testSelf"; width: number; reg: string; sub: string | null }
  | { kind: "zeroFlag"; width: number; reg: string; sub: string | null };

type CatState = {
  regs: CatRegVal[];
  pushed: SavedSlot[];
  frameBytes: number;
  flags: CatFlagFact | null;
  xmmDefined: boolean[];
  /** Per-GPR-index lower bound proven on each length parameter register. */
  paramMin: number[];
  /** Per-GPR-index aliased length parameter proven equal on this path (e.g. `cmp rsi, rcx; je`). */
  paramEq: (string | null)[];
};

const MAX_CATALOG_CODE_BYTES = 4096;
const MAX_CATALOG_STACK_BYTES = 512;

function fail(
  code: string,
  message: string,
  id: string | null,
  version: string | null,
  insn: DecodedInsn | null = null,
): CatalogVerifyReport {
  return {
    ok: false,
    code,
    message,
    id,
    version,
    offset: insn === null ? null : insn.offset,
    bytesHex: insn === null ? null : insn.bytesHex,
    facts: null,
  };
}

function gprIdx(arch: ArchDescriptor, name: string): number {
  return archGprIndex(arch, name);
}

function xmmIdx(arch: ArchDescriptor, name: string): number {
  return arch.vectorRegs.indexOf(name);
}

function widthMax(width: number): number {
  if (width === 8) return 255;
  if (width === 16) return 65535;
  return MAX_TRACKED;
}

function signMax(width: number): number {
  if (width === 8) return 127;
  if (width === 16) return 32767;
  if (width === 32) return 0x7fffffff;
  return MAX_TRACKED;
}

const MAX_ALIGN = 64;

function exactAlign(value: number): number {
  if (value === 0) return MAX_ALIGN;
  let rest = Math.abs(value);
  let align = 1;
  while (align < MAX_ALIGN && rest % 2 === 0) {
    rest = rest / 2;
    align = align * 2;
  }
  return align;
}

function mkInt(
  lo: number,
  hi: number,
  relReg: string | null = null,
  relMaxOff: number | null = null,
  align: number = 1,
  exactParam: string | null = null,
): IntRegVal {
  const a = align === 1 && lo === hi ? exactAlign(lo) : align;
  return { tag: "int", lo, hi, relReg, relMaxOff, align: a, exactParam };
}

function copyCatWalks(walks: readonly CatWalk[]): CatWalk[] {
  const out: CatWalk[] = [];
  for (const w of walks) out.push({ reg: w.reg, scale: w.scale, sum: w.sum });
  return out;
}

function equalCatWalks(a: readonly CatWalk[], b: readonly CatWalk[]): boolean {
  if (a.length !== b.length) return false;
  for (const x of a) {
    let found = false;
    for (const y of b) {
      if (x.reg === y.reg && x.scale === y.scale && x.sum === y.sum) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

function commonCatWalks(a: readonly CatWalk[], b: readonly CatWalk[]): CatWalk[] {
  const out: CatWalk[] = [];
  for (const x of a) {
    for (const y of b) {
      if (x.reg === y.reg && x.scale === y.scale && x.sum === y.sum) {
        out.push({ reg: x.reg, scale: x.scale, sum: x.sum });
      }
    }
  }
  return out;
}

function shiftCatWalks(walks: readonly CatWalk[], delta: number): CatWalk[] {
  const out: CatWalk[] = [];
  for (const w of walks) {
    const sum = w.sum + delta;
    if (sum >= -4096 && sum <= 4096) {
      out.push({ reg: w.reg, scale: w.scale, sum });
    }
  }
  return out;
}

/** A pointer moved by a constant, which keeps its region, bounds, and walk relations. */
function shiftCatalogPtr(value: PtrRegVal, delta: number): CatRegVal {
  if (value.nullable && delta !== 0) {
    return { tag: "other" };
  }
  if (value.offLo === null || value.offLo + delta < 0) {
    return { tag: "other" };
  }
  const offHi = value.offHi !== null && value.offHi + delta <= MAX_TRACKED ? value.offHi + delta : null;
  return {
    tag: "ptr",
    paramReg: value.paramReg,
    regions: value.regions,
    access: value.access,
    fixedSpan: value.fixedSpan,
    spanParamReg: value.spanParamReg,
    spanScale: value.spanScale,
    spanMin: value.spanMin,
    offLo: value.offLo + delta,
    offHi: offHi,
    maxOffMinusSpan: value.maxOffMinusSpan === null ? null : value.maxOffMinusSpan + delta,
    nullable: value.nullable,
    walks: shiftCatWalks(value.walks, delta),
  };
}

/**
 * The value an AArch64 operand modifier leaves in `Rm`, in the verifier's domain. A
 * pointer, a saved register, or an unknown value stays unknown once a modifier applies,
 * and an integer keeps its bound only when the model can compute what the modifier does to
 * it: the bound it produces is the bound of the value the instruction actually reads.
 */
function applyCatalogModifier(
  value: CatRegVal,
  modifier: Arm64OperandModifier | null,
  width: number,
): CatRegVal {
  if (modifier === null) return value;
  if (value.tag !== "int") return { tag: "other" };
  const bound = arm64ModifierBound({ lo: value.lo, hi: value.hi, align: value.align }, modifier, width);
  if (bound === null) return { tag: "other" };
  return mkInt(bound.lo, bound.hi, null, null, bound.align);
}

function copyRegVal(v: CatRegVal): CatRegVal {
  if (v.tag === "ptr") {
    return {
      tag: "ptr",
      paramReg: v.paramReg,
      regions: v.regions,
      access: v.access,
      fixedSpan: v.fixedSpan,
      spanParamReg: v.spanParamReg,
      spanScale: v.spanScale,
      spanMin: v.spanMin,
      offLo: v.offLo,
      offHi: v.offHi,
      maxOffMinusSpan: v.maxOffMinusSpan,
      nullable: v.nullable,
      walks: copyCatWalks(v.walks),
    };
  }
  if (v.tag === "int") {
    return {
      tag: "int",
      lo: v.lo,
      hi: v.hi,
      relReg: v.relReg,
      relMaxOff: v.relMaxOff,
      align: v.align,
      exactParam: v.exactParam,
    };
  }
  if (v.tag === "saved") {
    return { tag: "saved", origReg: v.origReg };
  }
  return { tag: "other" };
}

function copyState(s: CatState): CatState {
  const regs: CatRegVal[] = [];
  for (const r of s.regs) regs.push(copyRegVal(r));
  const pushed: SavedSlot[] = [];
  for (const slot of s.pushed) pushed.push({ reg: slot.reg, val: copyRegVal(slot.val) });
  return {
    regs,
    pushed,
    frameBytes: s.frameBytes,
    flags: s.flags,
    xmmDefined: s.xmmDefined.slice(),
    paramMin: s.paramMin.slice(),
    paramEq: s.paramEq.slice(),
  };
}

function flagsEqual(a: CatFlagFact | null, b: CatFlagFact | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.kind !== b.kind || a.width !== b.width) return false;
  if (a.kind === "cmp" && b.kind === "cmp") {
    return (
      a.lhsReg === b.lhsReg &&
      a.lhsSub === b.lhsSub &&
      a.rhsReg === b.rhsReg &&
      a.rhsSub === b.rhsSub &&
      a.rhsImm === b.rhsImm
    );
  }
  if (a.kind === "testSelf" && b.kind === "testSelf") return a.reg === b.reg && a.sub === b.sub;
  if (a.kind === "zeroFlag" && b.kind === "zeroFlag") return a.reg === b.reg && a.sub === b.sub;
  return false;
}

function flagsMentionReg(flags: CatFlagFact | null, reg: string): boolean {
  if (flags === null) return false;
  if (flags.kind === "cmp") {
    return flags.lhsReg === reg || flags.rhsReg === reg;
  }
  return flags.reg === reg;
}

function regValEqual(a: CatRegVal, b: CatRegVal): boolean {
  if (a.tag !== b.tag) return false;
  if (a.tag === "other") return true;
  if (a.tag === "saved" && b.tag === "saved") return a.origReg === b.origReg;
  if (a.tag === "int" && b.tag === "int") {
    return (
      a.lo === b.lo &&
      a.hi === b.hi &&
      a.relReg === b.relReg &&
      a.relMaxOff === b.relMaxOff &&
      a.align === b.align &&
      a.exactParam === b.exactParam
    );
  }
  if (a.tag === "ptr" && b.tag === "ptr") {
    return (
      a.paramReg === b.paramReg &&
      a.access === b.access &&
      a.fixedSpan === b.fixedSpan &&
      a.spanParamReg === b.spanParamReg &&
      a.spanScale === b.spanScale &&
      a.spanMin === b.spanMin &&
      a.offLo === b.offLo &&
      a.offHi === b.offHi &&
      a.maxOffMinusSpan === b.maxOffMinusSpan &&
      a.nullable === b.nullable &&
      equalCatWalks(a.walks, b.walks)
    );
  }
  return false;
}

function joinRegVal(a: CatRegVal, b: CatRegVal, widen: boolean): CatRegVal {
  if (regValEqual(a, b)) return copyRegVal(a);
  if (a.tag === "int" && b.tag === "ptr" && a.lo === 0 && a.hi === 0) {
    return { ...copyRegVal(b) as PtrRegVal, nullable: true };
  }
  if (a.tag === "ptr" && b.tag === "int" && b.lo === 0 && b.hi === 0) {
    return { ...copyRegVal(a) as PtrRegVal, nullable: true };
  }
  if (a.tag === "ptr" && b.tag === "ptr" && a.paramReg === b.paramReg) {
    let offLo: number | null = null;
    let offHi: number | null = null;
    if (a.offLo !== null && b.offLo !== null) {
      offLo = widen && b.offLo < a.offLo ? 0 : Math.min(a.offLo, b.offLo);
    }
    if (a.offHi !== null && b.offHi !== null) {
      if (widen && b.offHi > a.offHi) {
        offHi = b.offHi <= WIDEN_CAP ? WIDEN_CAP : null;
      } else {
        offHi = Math.max(a.offHi, b.offHi);
      }
    }
    let maxOffMinusSpan: number | null = null;
    if (a.maxOffMinusSpan !== null && b.maxOffMinusSpan !== null) {
      if (!widen || b.maxOffMinusSpan <= a.maxOffMinusSpan) {
        maxOffMinusSpan = Math.max(a.maxOffMinusSpan, b.maxOffMinusSpan);
      }
    }
    return {
      tag: "ptr",
      paramReg: a.paramReg,
      regions: a.regions,
      access: a.access,
      fixedSpan: a.fixedSpan,
      spanParamReg: a.spanParamReg,
      spanScale: a.spanScale,
      spanMin: Math.min(a.spanMin, b.spanMin),
      offLo,
      offHi,
      maxOffMinusSpan,
      nullable: a.nullable || b.nullable,
      walks: commonCatWalks(a.walks, b.walks),
    };
  }
  if (a.tag === "int" && b.tag === "int") {
    let lo = Math.min(a.lo, b.lo);
    let hi = Math.max(a.hi, b.hi);
    if (widen) {
      if (b.lo < a.lo) {
        lo = b.lo >= 1 ? 1 : 0;
      }
      if (b.hi > a.hi) {
        if (b.hi <= WIDEN_CAP) {
          hi = WIDEN_CAP;
        } else {
          return { tag: "other" };
        }
      }
    }
    let relReg: string | null = null;
    let relMaxOff: number | null = null;
    if (a.relReg !== null && a.relReg === b.relReg && a.relMaxOff !== null && b.relMaxOff !== null) {
      if (!widen || b.relMaxOff <= a.relMaxOff) {
        relReg = a.relReg;
        relMaxOff = Math.max(a.relMaxOff, b.relMaxOff);
      } else if (a.relMaxOff <= 0 && b.relMaxOff <= MAX_TRACKED) {
        relReg = a.relReg;
        relMaxOff = b.relMaxOff;
      }
    }
    const align = a.align < b.align ? a.align : b.align;
    const exactParam = a.exactParam !== null && a.exactParam === b.exactParam ? a.exactParam : null;
    return mkInt(lo, hi, relReg, relMaxOff, align, exactParam);
  }
  return { tag: "other" };
}

function normalizeCatState(
  arch: ArchDescriptor,
  state: CatState,
  lengthParamIndices: readonly number[],
  paramMax: readonly number[],
): CatState {
  const next = copyState(state);
  for (let i = 0; i < next.regs.length; i++) {
    const val = next.regs[i] as CatRegVal;
    if (val.tag !== "int") continue;
    let lo = val.lo;
    let hi = val.hi;
    let relReg = val.relReg;
    let relMaxOff = val.relMaxOff;
    const align = val.align === 1 && lo === hi ? exactAlign(lo) : val.align;
    // If `val.hi <= paramMin[p]`, then `val <= param(p) + (hi - paramMin[p])`.
    if (relReg === null) {
      for (const pIdx of lengthParamIndices) {
        const pMin = next.paramMin[pIdx] as number;
        if (hi <= pMin) {
          relReg = arch.gpr64[pIdx] as string;
          relMaxOff = hi - pMin;
          break;
        }
      }
    } else if (relMaxOff !== null) {
      const pIdx = gprIdx(arch, relReg);
      if (pIdx >= 0) {
        const pMin = next.paramMin[pIdx] as number;
        if (hi <= pMin && hi - pMin < relMaxOff) {
          relMaxOff = hi - pMin;
        }
        const pMax = paramMax[pIdx] as number;
        if (pMax + relMaxOff < hi) {
          hi = pMax + relMaxOff;
        }
      }
    }
    if (align > 1) {
      lo = Math.ceil(lo / align) * align;
      hi = Math.floor(hi / align) * align;
    }
    next.regs[i] = lo > hi ? { tag: "other" } : mkInt(lo, hi, relReg, relMaxOff, align, val.exactParam);
  }
  return next;
}

function joinStates(
  a: CatState,
  b: CatState,
  widen: boolean,
): { ok: true; state: CatState; changed: boolean } | { ok: false; message: string } {
  if (a.frameBytes !== b.frameBytes) {
    return {
      ok: false,
      message: `stack frame mismatch at control-flow join (${String(a.frameBytes)} vs ${String(b.frameBytes)} bytes)`,
    };
  }
  if (a.pushed.length !== b.pushed.length) {
    return {
      ok: false,
      message: `saved-register stack depth mismatch at join (${String(a.pushed.length)} vs ${String(b.pushed.length)})`,
    };
  }
  const pushed: SavedSlot[] = [];
  let changed = false;
  for (let i = 0; i < a.pushed.length; i++) {
    const sa = a.pushed[i] as SavedSlot;
    const sb = b.pushed[i] as SavedSlot;
    if (sa.reg !== sb.reg) {
      return {
        ok: false,
        message: `saved-register slot ${String(i)} disagrees at join (${sa.reg} vs ${sb.reg})`,
      };
    }
    const jv = joinRegVal(sa.val, sb.val, widen);
    if (!regValEqual(sa.val, jv)) changed = true;
    pushed.push({ reg: sa.reg, val: jv });
  }
  const regs: CatRegVal[] = [];
  for (let i = 0; i < a.regs.length; i++) {
    const ra = a.regs[i] as CatRegVal;
    const rb = b.regs[i] as CatRegVal;
    const jr = joinRegVal(ra, rb, widen);
    if (!regValEqual(ra, jr)) changed = true;
    regs.push(jr);
  }
  const xmmDefined: boolean[] = [];
  for (let i = 0; i < a.xmmDefined.length; i++) {
    const nextDef = (a.xmmDefined[i] as boolean) && (b.xmmDefined[i] as boolean);
    if (nextDef !== a.xmmDefined[i]) changed = true;
    xmmDefined.push(nextDef);
  }
  const paramMin: number[] = [];
  for (let i = 0; i < a.paramMin.length; i++) {
    const ma = a.paramMin[i] as number;
    const mb = b.paramMin[i] as number;
    const mn = widen && mb < ma ? 0 : Math.min(ma, mb);
    if (mn !== ma) changed = true;
    paramMin.push(mn);
  }
  const paramEq: (string | null)[] = [];
  for (let i = 0; i < a.paramEq.length; i++) {
    const ea = a.paramEq[i] ?? null;
    const eb = b.paramEq[i] ?? null;
    const eq = ea !== null && ea === eb ? ea : null;
    if (eq !== ea) changed = true;
    paramEq.push(eq);
  }
  const nextFlags = flagsEqual(a.flags, b.flags) ? a.flags : null;
  if (!flagsEqual(a.flags, nextFlags)) changed = true;
  return {
    ok: true,
    state: { regs, pushed, frameBytes: a.frameBytes, flags: nextFlags, xmmDefined, paramMin, paramEq },
    changed,
  };
}

function parseSpanSpec(
  expr: SpanExpr,
  paramMins: ReadonlyMap<string, number>,
): { fixedSpan: number | null; spanParamReg: string | null; spanScale: number; spanMin: number } {
  if (expr.op === "const") {
    return { fixedSpan: expr.value, spanParamReg: null, spanScale: 1, spanMin: expr.value };
  }
  if (expr.op === "param") {
    const mn = paramMins.get(expr.reg) ?? 0;
    return { fixedSpan: null, spanParamReg: expr.reg, spanScale: 1, spanMin: mn };
  }
  if (expr.op === "mul") {
    if (expr.a.op === "param" && expr.b.op === "const" && expr.b.value > 0) {
      const mn = (paramMins.get(expr.a.reg) ?? 0) * expr.b.value;
      return { fixedSpan: null, spanParamReg: expr.a.reg, spanScale: expr.b.value, spanMin: mn };
    }
    if (expr.b.op === "param" && expr.a.op === "const" && expr.a.value > 0) {
      const mn = (paramMins.get(expr.b.reg) ?? 0) * expr.a.value;
      return { fixedSpan: null, spanParamReg: expr.b.reg, spanScale: expr.a.value, spanMin: mn };
    }
  }
  const evalMin = (e: SpanExpr): number => {
    if (e.op === "const") return e.value;
    if (e.op === "param") return paramMins.get(e.reg) ?? 0;
    if (e.op === "add") return evalMin(e.a) + evalMin(e.b);
    if (e.op === "mul") return evalMin(e.a) * evalMin(e.b);
    return 0;
  };
  return { fixedSpan: null, spanParamReg: null, spanScale: 1, spanMin: evalMin(expr) };
}

function profileForContract(contract: RoutineContract): LeafProfile {
  return contract.isa_profile === "zerolang-simd-v1" ? SIMD_PROFILE : LEAF_PROFILE;
}

function isWideU64Param(width: number, max: RoutineContract["abi"]["params"][number] extends never ? never : number | string): boolean {
  if (width !== 64) return false;
  if (max === "profile.max_u64") return true;
  return typeof max === "number" && max > MAX_TRACKED;
}

function entryStateFor(contract: RoutineContract, arch: ArchDescriptor): CatState {
  const profile = profileForContract(contract);
  const regs: CatRegVal[] = [];
  const paramMin: number[] = [];
  for (let i = 0; i < arch.gprCount; i++) {
    const name = arch.gpr64[i] as string;
    if (arch.calleeSaved.indexOf(name) >= 0) {
      regs.push({ tag: "saved", origReg: name });
    } else {
      regs.push({ tag: "other" });
    }
    paramMin.push(0);
  }
  const xmmDefined: boolean[] = [];
  for (let i = 0; i < arch.vectorRegs.length; i++) xmmDefined.push(false);

  const paramMinMap = new Map<string, number>();
  for (const param of contract.abi.params) {
    if (param.kind === "int") {
      const idx = gprIdx(arch, param.reg);
      const lo = param.min >= 0 ? param.min : 0;
      if (param.min >= 0) {
        paramMinMap.set(param.reg, lo);
        if (idx >= 0) {
          paramMin[idx] = lo;
          if (isWideU64Param(param.width, param.max)) {
            regs[idx] = { tag: "other" };
          } else {
            const declared = limitValue(param.max, profile);
            const clamp = widthMax(param.width);
            const hi = declared < clamp ? declared : clamp;
            regs[idx] = mkInt(lo, hi, param.reg, 0, 1, param.reg);
          }
        }
      }
    } else if (param.kind === "f32" || param.kind === "vec4f") {
      const xIdx = xmmIdx(arch, param.reg);
      if (xIdx >= 0) xmmDefined[xIdx] = true;
    }
  }

  for (const param of contract.abi.params) {
    if (param.kind === "ptr" || param.kind === "struct_ptr") {
      const idx = gprIdx(arch, param.reg);
      if (idx >= 0) {
        const span = parseSpanSpec(param.span_bytes, paramMinMap);
        const walks: CatWalk[] =
          span.spanParamReg !== null ? [{ reg: span.spanParamReg, scale: span.spanScale, sum: 0 }] : [];
        regs[idx] = {
          tag: "ptr",
          paramReg: param.reg,
          regions: param.regions,
          access: param.access,
          fixedSpan: span.fixedSpan,
          spanParamReg: span.spanParamReg,
          spanScale: span.spanScale,
          spanMin: span.spanMin,
          offLo: 0,
          offHi: 0,
          maxOffMinusSpan: null,
          nullable: param.nullable,
          walks,
        };
      }
    }
  }
  const paramEq: (string | null)[] = [];
  for (let i = 0; i < arch.gprCount; i++) paramEq.push(null);
  return { regs, pushed: [], frameBytes: 0, flags: null, xmmDefined, paramMin, paramEq };
}

function isSavedOnStack(state: CatState, reg: string): boolean {
  for (const slot of state.pushed) {
    if (slot.reg === reg) return true;
  }
  return false;
}

function checkMemAccesses(
  insn: DecodedInsn,
  state: CatState,
  arch: ArchDescriptor,
): string | null {
  for (const access of insn.memAccess) {
    if (access.ripRelative || access.base === null) {
      return "RIP-relative or absolute memory addressing is not allowed in catalog bundles";
    }
    if (insn.opClass === "lea" || insn.opClass === "push" || insn.opClass === "pop") {
      continue;
    }
    if (archNormalizeReg(arch, access.base) === arch.stackReg) {
      if (access.index !== null) {
        return "indexed stack addressing is not allowed in catalog bundles";
      }
      if (state.frameBytes > 0) {
        if (access.disp < 0 || access.disp + access.width > state.frameBytes) {
          return `stack access [${arch.stackReg}${access.disp >= 0 ? "+" : ""}${String(access.disp)}] (${String(access.width)} B) leaves the ${String(state.frameBytes)}-byte local frame`;
        }
      } else {
        if (access.disp < -arch.redZoneBytes || access.disp + access.width > 0) {
          return `stack access [${arch.stackReg}${access.disp >= 0 ? "+" : ""}${String(access.disp)}] (${String(access.width)} B) leaves the ${String(arch.redZoneBytes)}-byte red zone or reaches saved slots`;
        }
      }
      continue;
    }
    const baseIdx = gprIdx(arch, access.base);
    if (baseIdx < 0) {
      return `unknown memory base register ${access.base}`;
    }
    const baseVal = state.regs[baseIdx] as CatRegVal;
    if (baseVal.tag !== "ptr") {
      return `memory access through ${access.base}, which is not derived from a declared pointer parameter`;
    }
    if (baseVal.nullable) {
      return `memory access through ${access.base}, which may be the null pointer`;
    }
    if (access.kind !== "read" && baseVal.access === "read") {
      return `write through ${access.base} targets read-only parameter ${baseVal.paramReg}`;
    }

    // Check walking-pointer invariants (`off + scale * counter == span + sum`), which bound
    // `off <= span + sum - counter.lo * scale` even after `offHi` widens.
    let walkMaxOffMinusSpan: number | null = null;
    if (access.index === null && baseVal.walks.length > 0) {
      for (const walk of baseVal.walks) {
        const wIdx = gprIdx(arch, walk.reg);
        const counter = wIdx >= 0 ? (state.regs[wIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (counter.tag !== "int") continue;
        const rel = walk.sum - counter.lo * walk.scale;
        if (walkMaxOffMinusSpan === null || rel < walkMaxOffMinusSpan) {
          walkMaxOffMinusSpan = rel;
        }
      }
    }

    // Fail-closed span check: every access (constant, offset, or indexed) must be proven
    // inside the parameter's declared span.
    if (baseVal.offLo === null || (baseVal.offHi === null && walkMaxOffMinusSpan === null)) {
      return `memory access through ${access.base} has an unproven offset into ${baseVal.paramReg}`;
    }
    let idxLo = 0;
    let idxHi = 0;
    let idxVal: IntRegVal | null = null;
    if (access.index !== null) {
      const iIdx = gprIdx(arch, access.index);
      const rawIdx = iIdx >= 0 ? (state.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
      if (rawIdx.tag !== "int") {
        return `indexed memory access through ${access.index}, which has no proven bound for ${baseVal.paramReg}`;
      }
      if (rawIdx.hi * access.scale > MAX_TRACKED) {
        return `indexed memory access through ${access.index} exceeds tracked span bounds`;
      }
      idxVal = rawIdx;
      idxLo = rawIdx.lo * access.scale;
      idxHi = rawIdx.hi * access.scale;
    }

    const startLo = baseVal.offLo + idxLo + access.disp;
    if (startLo < 0) {
      return `memory access at offset ${String(startLo)} starts before ${baseVal.paramReg}`;
    }

    if (baseVal.fixedSpan !== null) {
      if (baseVal.offHi === null) {
        return `memory access through ${access.base} has an unproven upper offset into ${baseVal.paramReg}`;
      }
      const startHi = baseVal.offHi + idxHi + access.disp;
      if (startHi + access.width > baseVal.fixedSpan) {
        return `memory access [${String(startLo)}, ${String(startHi + access.width)}) exceeds declared ${String(baseVal.fixedSpan)}-byte span of ${baseVal.paramReg}`;
      }
      continue;
    }

    // Dynamic span: proven by walking invariant, parameter minimum length, or index relative bound.
    const provenByWalk =
      walkMaxOffMinusSpan !== null && walkMaxOffMinusSpan + access.disp + access.width <= 0;
    if (provenByWalk) {
      continue;
    }
    if (baseVal.offHi === null) {
      return `memory access through ${access.base} has an unproven upper offset into ${baseVal.paramReg}`;
    }
    const startHi = baseVal.offHi + idxHi + access.disp;
    const paramIdx = baseVal.spanParamReg !== null ? gprIdx(arch, baseVal.spanParamReg) : -1;
    const liveMin = paramIdx >= 0 ? (state.paramMin[paramIdx] as number) * baseVal.spanScale : baseVal.spanMin;
    const eqParam = paramIdx >= 0 ? (state.paramEq[paramIdx] ?? null) : null;
    const eqIdx = eqParam !== null ? gprIdx(arch, eqParam) : -1;
    const eqMin = eqIdx >= 0 ? (state.paramMin[eqIdx] as number) * baseVal.spanScale : 0;
    const minSpan = Math.max(liveMin, eqMin, baseVal.spanMin);
    const provenByMin = startHi + access.width <= minSpan;
    const relMatchesSpan =
      idxVal !== null &&
      idxVal.relReg !== null &&
      (idxVal.relReg === baseVal.spanParamReg || (eqParam !== null && idxVal.relReg === eqParam));
    const provenByRel =
      baseVal.spanParamReg !== null &&
      idxVal !== null &&
      relMatchesSpan &&
      idxVal.relMaxOff !== null &&
      access.scale === baseVal.spanScale &&
      baseVal.offHi + access.disp + access.width <= -idxVal.relMaxOff * access.scale;

    if (!provenByMin && !provenByRel) {
      return `memory access through ${access.base} is not proven within the declared span of ${baseVal.paramReg}`;
    }
  }
  return null;
}

function checkClobbers(
  insn: DecodedInsn,
  state: CatState,
  contract: RoutineContract,
  arch: ArchDescriptor,
): string | null {
  if (
    insn.flagEffect !== "none" &&
    (contract.abi.preserves.indexOf("flags") >= 0 || contract.abi.clobbers.indexOf("flags") < 0)
  ) {
    return `modifies flags via ${insn.opName}, which contract declares in abi.preserves`;
  }
  for (const written of insn.writesRegs) {
    const canon = archNormalizeReg(arch, written);
    if (canon === "flags") {
      if (contract.abi.preserves.indexOf("flags") >= 0 || contract.abi.clobbers.indexOf("flags") < 0) {
        return `modifies flags via ${insn.opName}, which contract declares in abi.preserves`;
      }
      continue;
    }
    if (arch.vectorRegs.indexOf(canon) >= 0) {
      if (contract.abi.preserves.indexOf(canon) >= 0) {
        return `writes ${canon}, which contract declares in abi.preserves`;
      }
      if (contract.schema === "zerolang-contract-v2" && contract.abi.clobbers.indexOf(canon) < 0) {
        return `writes ${canon}, which is not declared in abi.clobbers`;
      }
      continue;
    }
    if (arch.gpr64.indexOf(canon) >= 0) {
      if (contract.abi.clobbers.indexOf(canon) < 0 && !isSavedOnStack(state, canon)) {
        return `writes ${canon}, which contract declares in abi.preserves without saving it on the stack`;
      }
    }
  }
  return null;
}

function paramRegForName(contract: RoutineContract, name: string): string {
  for (const param of contract.abi.params) {
    if (param.name === name) return param.reg;
  }
  return name;
}

function checkReturnPostconditions(
  arch: ArchDescriptor,
  state: CatState,
  contract: RoutineContract,
): { code: string; message: string } | null {
  const profile = profileForContract(contract);
  for (const ret of contract.abi.returns) {
    const problem = checkOneReturn(arch, state, contract, ret, profile);
    if (problem !== null) return problem;
  }
  return null;
}

function checkOneReturn(
  arch: ArchDescriptor,
  state: CatState,
  contract: RoutineContract,
  ret: ContractReturn,
  profile: LeafProfile,
): { code: string; message: string } | null {
  if (ret.kind !== "int" && ret.kind !== "ptr" && ret.kind !== "ptr_alias") {
    const xIdx = xmmIdx(arch, ret.reg);
    if (xIdx < 0 || state.xmmDefined[xIdx] !== true) {
      return {
        code: "return-value",
        message: `return ${ret.name} (${ret.reg}) is not established on this return path`,
      };
    }
    return null;
  }
  const idx = gprIdx(arch, ret.reg);
  const value: CatRegVal = idx >= 0 ? (state.regs[idx] as CatRegVal) : { tag: "other" };
  if (ret.kind === "int") {
    if (ret.min < 0) {
      if (value.tag === "ptr") {
        return { code: "return-value", message: `return ${ret.name} (${ret.reg}) is declared an integer but holds a pointer` };
      }
      return null;
    }
    if (value.tag === "ptr") {
      return { code: "return-value", message: `return ${ret.name} (${ret.reg}) is declared an integer but holds a pointer` };
    }
    const clamp = widthMax(ret.width);
    const declared = limitValue(ret.max, profile);
    const hi = declared < clamp ? declared : clamp;
    if (value.tag === "other") {
      if (
        ret.width === 64 &&
        !ret.signed &&
        ret.min === 0 &&
        ret.max === "profile.max_u64" &&
        ret.max_param === undefined
      ) {
        return null;
      }
      return {
        code: "return-value",
        message: `return ${ret.name} (${ret.reg}) has no proven value inside ${String(ret.min)}..${String(hi)}`,
      };
    }
    if (value.tag === "saved") {
      return { code: "return-value", message: `return ${ret.name} (${ret.reg}) holds a saved register, not an integer` };
    }
    if (value.lo < ret.min || value.hi > hi) {
      return {
        code: "return-range-violation",
        message: `return ${ret.name} (${ret.reg}) can be ${String(value.lo)}..${String(value.hi)}, outside declared ${String(ret.min)}..${String(hi)}`,
      };
    }
    if (ret.max_param !== undefined) {
      const paramReg = paramRegForName(contract, ret.max_param);
      const pIdx = gprIdx(arch, paramReg);
      const liveMin = pIdx >= 0 ? (state.paramMin[pIdx] as number) : 0;
      const eqParam = pIdx >= 0 ? (state.paramEq[pIdx] ?? null) : null;
      const provenByMin = value.hi <= liveMin;
      const provenByRel =
        value.relReg !== null &&
        (value.relReg === paramReg || (eqParam !== null && value.relReg === eqParam)) &&
        value.relMaxOff !== null &&
        value.relMaxOff <= 0;
      if (!provenByMin && !provenByRel) {
        return {
          code: "return-range-violation",
          message: `return ${ret.name} (${ret.reg}) is not proven <= max_param ${ret.max_param}`,
        };
      }
    }
    return null;
  }
  if (ret.kind === "ptr") {
    if (ret.nullable && value.tag === "int" && value.lo === 0 && value.hi === 0) {
      return null;
    }
    if (value.tag !== "ptr") {
      return { code: "return-value", message: `return ${ret.name} (${ret.reg}) is declared a pointer but holds no proven pointer` };
    }
    if (!ret.nullable && value.nullable) {
      return { code: "return-value", message: `return ${ret.name} (${ret.reg}) may be null, which the contract forbids` };
    }
    if (value.regions.indexOf(ret.region) < 0) {
      return {
        code: "return-range-violation",
        message: `return ${ret.name} (${ret.reg}) does not point into declared region "${ret.region}"`,
      };
    }
    if (value.offLo === null || value.offLo < 0) {
      return {
        code: "return-range-violation",
        message: `return ${ret.name} (${ret.reg}) has an unproven or negative offset`,
      };
    }
    const retSpan = parseSpanSpec(ret.span_bytes, new Map<string, number>());
    if (retSpan.fixedSpan !== null) {
      const need = retSpan.fixedSpan;
      if (value.fixedSpan !== null) {
        if (value.offHi === null || value.offHi + need > value.fixedSpan) {
          return {
            code: "return-range-violation",
            message: `return ${ret.name} (${ret.reg}) does not prove a ${String(need)}-byte readable span inside ${value.paramReg}`,
          };
        }
      } else {
        let bestRel: number | null = value.maxOffMinusSpan;
        for (const walk of value.walks) {
          const wIdx = gprIdx(arch, walk.reg);
          const counter = wIdx >= 0 ? (state.regs[wIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
          if (counter.tag !== "int") continue;
          const rel = walk.sum - counter.lo * walk.scale;
          if (bestRel === null || rel < bestRel) {
            bestRel = rel;
          }
        }
        const paramIdx = value.spanParamReg !== null ? gprIdx(arch, value.spanParamReg) : -1;
        const liveMin = paramIdx >= 0 ? (state.paramMin[paramIdx] as number) * value.spanScale : value.spanMin;
        const eqParam = paramIdx >= 0 ? (state.paramEq[paramIdx] ?? null) : null;
        const eqIdx = eqParam !== null ? gprIdx(arch, eqParam) : -1;
        const eqMin = eqIdx >= 0 ? (state.paramMin[eqIdx] as number) * value.spanScale : 0;
        const minSpan = Math.max(liveMin, eqMin, value.spanMin);
        const provenByRel = bestRel !== null && bestRel + need <= 0;
        const provenByMin = value.offHi !== null && value.offHi + need <= minSpan;
        if (need > 0 && !provenByRel && !provenByMin) {
          return {
            code: "return-range-violation",
            message: `return ${ret.name} (${ret.reg}) does not prove a ${String(need)}-byte readable span inside ${value.paramReg}`,
          };
        }
      }
      return null;
    }
    if (retSpan.spanParamReg !== null) {
      const pIdx = value.spanParamReg !== null ? gprIdx(arch, value.spanParamReg) : -1;
      const eqParam = pIdx >= 0 ? (state.paramEq[pIdx] ?? null) : null;
      const matchesParam =
        value.spanParamReg !== null &&
        (value.spanParamReg === retSpan.spanParamReg || eqParam === retSpan.spanParamReg) &&
        value.spanScale >= retSpan.spanScale;
      if (value.offLo === 0 && value.offHi === 0 && matchesParam) {
        return null;
      }
    }
    return {
      code: "return-range-violation",
      message: `return ${ret.name} (${ret.reg}) does not prove its declared readable span`,
    };
  }
  // ptr_alias
  const aliasedReg = paramRegForName(contract, ret.same_as_param);
  if (value.tag !== "ptr" || value.paramReg !== aliasedReg || value.nullable || value.offLo !== 0 || value.offHi !== 0) {
    return {
      code: "return-value",
      message: `return ${ret.name} (${ret.reg}) is not proven to alias parameter ${ret.same_as_param} (${aliasedReg}) at offset 0`,
    };
  }
  return null;
}

function writeGpr(arch: ArchDescriptor, state: CatState, reg: string, sub: string | null, val: CatRegVal): void {
  const idx = gprIdx(arch, archNormalizeReg(arch, reg));
  if (idx < 0) return;
  if (sub === null || sub === "full64") {
    state.regs[idx] = val;
    return;
  }
  if (sub === "low32") {
    if (val.tag === "int" && val.hi <= 0xffffffff) {
      state.regs[idx] = val;
    } else {
      state.regs[idx] = mkInt(0, 0xffffffff);
    }
    return;
  }
  const old = state.regs[idx] as CatRegVal;
  const zeroed = old.tag === "int" && old.lo === 0 && old.hi === 0;
  if (zeroed && val.tag === "int") {
    if (sub === "low8" && val.hi <= 255) {
      state.regs[idx] = val;
      return;
    }
    if (sub === "low16" && val.hi <= 65535) {
      state.regs[idx] = val;
      return;
    }
  }
  state.regs[idx] = { tag: "other" };
}

function readGprSub(arch: ArchDescriptor, state: CatState, reg: string, sub: string | null): CatRegVal {
  const idx = gprIdx(arch, archNormalizeReg(arch, reg));
  if (idx < 0) return { tag: "other" };
  const val = state.regs[idx] as CatRegVal;
  if (sub === "high8") return { tag: "other" };
  if (sub === "low8") {
    return val.tag === "int" && val.hi <= 255 ? val : mkInt(0, 255);
  }
  if (sub === "low16") {
    return val.tag === "int" && val.hi <= 65535 ? val : mkInt(0, 65535);
  }
  if (sub === "low32") {
    return val.tag === "int" && val.hi <= 0xffffffff ? val : mkInt(0, 0xffffffff);
  }
  return val;
}

function catFlagFactFor(arch: ArchDescriptor, insn: DecodedInsn): CatFlagFact | null {
  if (insn.opWidth === 128 || insn.opWidth === 256 || insn.opWidth === 512) return null;
  if (insn.flagEffect === "cmp" && insn.memAccess.length === 0 && insn.dstReg !== null) {
    const lhsReg = archNormalizeReg(arch, insn.dstReg);
    const rhsReg = insn.srcReg !== null ? archNormalizeReg(arch, insn.srcReg) : null;
    const rhsImm = insn.srcReg === null && insn.immediate !== null && insn.immediate >= 0 ? insn.immediate : null;
    if (rhsReg === null && rhsImm === null) return null;
    return { kind: "cmp", width: insn.opWidth, lhsReg, lhsSub: insn.dstSubReg, rhsReg, rhsSub: insn.srcSubReg, rhsImm };
  }
  if (insn.flagEffect === "test" && insn.memAccess.length === 0 && insn.dstReg !== null && insn.srcReg !== null && insn.dstReg === insn.srcReg && insn.dstSubReg !== "high8") {
    return { kind: "testSelf", width: insn.opWidth, reg: archNormalizeReg(arch, insn.dstReg), sub: insn.dstSubReg };
  }
  if (
    insn.flagEffect === "zero_only" &&
    insn.opName !== "bsf" &&
    insn.opName !== "bsr" &&
    insn.memAccess.length === 0 &&
    insn.dstReg !== null &&
    insn.dstSubReg !== "high8"
  ) {
    return { kind: "zeroFlag", width: insn.opWidth, reg: archNormalizeReg(arch, insn.dstReg), sub: insn.dstSubReg };
  }
  return null;
}

function refineCatalogBranch(arch: ArchDescriptor, state: CatState, cc: string): CatState | null {
  const flags = state.flags;
  if (flags === null) return copyState(state);
  const next = copyState(state);

  if (flags.kind === "testSelf" || flags.kind === "zeroFlag") {
    if (cc !== "e" && cc !== "ne") return next;
    const idx = gprIdx(arch, flags.reg);
    if (idx < 0) return next;
    const held = next.regs[idx] as CatRegVal;
    if (held.tag === "ptr" && held.nullable) {
      if (flags.width !== 64) {
        return next;
      }
      if (cc === "e") {
        next.regs[idx] = mkInt(0, 0);
      } else {
        next.regs[idx] = { ...held, nullable: false };
      }
      return next;
    }
    if (held.tag === "int" && held.hi <= widthMax(flags.width)) {
      if (cc === "e") {
        if (held.lo > 0) return null;
        next.regs[idx] = mkInt(0, 0, held.relReg, held.relMaxOff, MAX_ALIGN, held.exactParam);
      } else {
        let nextLo = Math.max(held.lo, 1);
        if (held.align > 1) {
          nextLo = Math.ceil(nextLo / held.align) * held.align;
        }
        if (nextLo > held.hi) return null;
        next.regs[idx] = mkInt(nextLo, held.hi, held.relReg, held.relMaxOff, held.align, held.exactParam);
        if (held.relReg !== null && held.relMaxOff !== null) {
          const pIdx = gprIdx(arch, held.relReg);
          if (pIdx >= 0 && nextLo - held.relMaxOff > (next.paramMin[pIdx] as number)) {
            next.paramMin[pIdx] = nextLo - held.relMaxOff;
          }
        }
      }
    }
    return next;
  }

  // cmp lhs, rhs
  if (flags.lhsSub === "high8" || flags.rhsSub === "high8") return next;
  const lIdx = gprIdx(arch, flags.lhsReg);
  if (lIdx < 0) return next;
  const lRaw = next.regs[lIdx] as CatRegVal;
  if (lRaw.tag !== "int") return next;
  const wMax = widthMax(flags.width);
  if (lRaw.hi > wMax) return next;

  let rLo: number;
  let rHi: number;
  let rIdx = -1;
  let rRaw: IntRegVal | null = null;
  if (flags.rhsReg !== null) {
    rIdx = gprIdx(arch, flags.rhsReg);
    const rv = rIdx >= 0 ? (next.regs[rIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    if (rv.tag !== "int" || rv.hi > wMax) return next;
    rRaw = rv;
    rLo = rv.lo;
    rHi = rv.hi;
  } else if (flags.rhsImm !== null && flags.rhsImm <= wMax) {
    rLo = flags.rhsImm;
    rHi = flags.rhsImm;
  } else {
    return next;
  }

  if (cc === "ns" && flags.rhsImm === 0 && flags.width !== 64) {
    const nextHi = Math.min(lRaw.hi, signMax(flags.width));
    if (lRaw.lo > nextHi) return null;
    next.regs[lIdx] = mkInt(lRaw.lo, nextHi, lRaw.relReg, lRaw.relMaxOff, lRaw.align, lRaw.exactParam);
    return next;
  }

  // Unsigned comparisons (and signed when both operands sit inside [0, signMax])
  let cond = cc;
  if (cond === "l" || cond === "nge" || cond === "ge" || cond === "nl" || cond === "le" || cond === "ng" || cond === "g" || cond === "nle") {
    const sMax = signMax(flags.width);
    if (lRaw.hi > sMax || rHi > sMax) return next;
    if (cond === "l" || cond === "nge") cond = "b";
    else if (cond === "ge" || cond === "nl") cond = "ae";
    else if (cond === "le" || cond === "ng") cond = "be";
    else cond = "a";
  }
  if (cond === "c" || cond === "nae") cond = "b";
  if (cond === "nb" || cond === "nc") cond = "ae";
  if (cond === "na") cond = "be";
  if (cond === "nbe") cond = "a";

  const updateL = (lo: number, hi: number, relReg: string | null, relMaxOff: number | null): boolean => {
    let nLo = Math.max(lRaw.lo, lo);
    let nHi = Math.min(lRaw.hi, hi);
    if (lRaw.align > 1) {
      nLo = Math.ceil(nLo / lRaw.align) * lRaw.align;
      nHi = Math.floor(nHi / lRaw.align) * lRaw.align;
    }
    if (nLo > nHi) return false;
    next.regs[lIdx] = mkInt(nLo, nHi, relReg, relMaxOff, lRaw.align, lRaw.exactParam);
    if (relReg === flags.lhsReg && relMaxOff === 0 && nLo > (next.paramMin[lIdx] as number)) {
      next.paramMin[lIdx] = nLo;
    }
    return true;
  };

  if (cond === "b") {
    const sharedAlign = rRaw !== null ? Math.min(lRaw.align, rRaw.align) : 1;
    let relReg = lRaw.relReg;
    let relMaxOff = lRaw.relMaxOff;
    if (rRaw !== null && rRaw.relReg !== null && rRaw.relMaxOff !== null) {
      const bound = rRaw.relMaxOff - sharedAlign;
      if (relReg === rRaw.relReg && relMaxOff !== null) {
        relMaxOff = Math.min(relMaxOff, bound);
      } else {
        relReg = rRaw.relReg;
        relMaxOff = bound;
      }
    }
    if (!updateL(lRaw.lo, rHi - sharedAlign, relReg, relMaxOff)) return null;
    if (rIdx >= 0 && rRaw !== null) {
      const nrLo = Math.max(rRaw.lo, lRaw.lo + sharedAlign);
      if (nrLo > rRaw.hi) return null;
      next.regs[rIdx] = mkInt(nrLo, rRaw.hi, rRaw.relReg, rRaw.relMaxOff, rRaw.align, rRaw.exactParam);
      if (rRaw.relReg === flags.rhsReg && rRaw.relMaxOff === 0 && nrLo > (next.paramMin[rIdx] as number)) {
        next.paramMin[rIdx] = nrLo;
      }
    }
  } else if (cond === "be") {
    let relReg = lRaw.relReg;
    let relMaxOff = lRaw.relMaxOff;
    if (rRaw !== null && rRaw.relReg !== null && rRaw.relMaxOff !== null) {
      const bound = rRaw.relMaxOff;
      if (relReg === rRaw.relReg && relMaxOff !== null) {
        relMaxOff = Math.min(relMaxOff, bound);
      } else {
        relReg = rRaw.relReg;
        relMaxOff = bound;
      }
    }
    if (!updateL(lRaw.lo, rHi, relReg, relMaxOff)) return null;
  } else if (cond === "ae") {
    if (!updateL(rLo, lRaw.hi, lRaw.relReg, lRaw.relMaxOff)) return null;
  } else if (cond === "a") {
    if (!updateL(rLo + 1, lRaw.hi, lRaw.relReg, lRaw.relMaxOff)) return null;
  } else if (cond === "e") {
    if (!updateL(rLo, rHi, lRaw.relReg, lRaw.relMaxOff)) return null;
    if (rIdx >= 0 && rRaw !== null && flags.rhsReg !== null) {
      if (lRaw.exactParam === flags.lhsReg && rRaw.exactParam === flags.rhsReg) {
        next.paramEq[lIdx] = flags.rhsReg;
        next.paramEq[rIdx] = flags.lhsReg;
      }
    }
  } else if (cond === "ne") {
    if (rLo === 0 && rHi === 0) {
      if (!updateL(1, lRaw.hi, lRaw.relReg, lRaw.relMaxOff)) return null;
    } else if (rRaw !== null && rRaw.exactParam !== null && lRaw.relReg === rRaw.exactParam && lRaw.relMaxOff === 0) {
      if (!updateL(lRaw.lo, rHi - 1, lRaw.relReg, -1)) return null;
    }
  }
  return next;
}

/**
 * Refines a branch edge for the instruction that branches, not for the flags the previous
 * instruction left behind. AArch64 `cbz`/`cbnz` test their own register and `tbz`/`tbnz`,
 * `b.al`, and `b.nv` consult no flag at all, so only a 64-bit `cbz`/`cbnz` refines anything
 * here and it refines the register it names. Every other conditional branch reads NZCV as
 * the x86-64 path does.
 */
function refineCatalogInsnBranch(
  arch: ArchDescriptor,
  state: CatState,
  insn: DecodedInsn,
  taken: boolean,
): CatState | null {
  if (insn.condition === null) {
    return copyState(state);
  }
  if (arch.id === "linux-aarch64") {
    if (insn.opName === "cbz" || insn.opName === "cbnz") {
      const testsZero = (insn.opName === "cbz") === taken;
      // A `w` register names the low 32 bits, so a test of it says nothing about the
      // 64-bit value the register holds.
      if (insn.opWidth !== 64 || insn.srcReg === null) {
        return copyState(state);
      }
      const saved = state.flags;
      const synthetic: CatState = {
        ...state,
        flags: { kind: "testSelf", width: 64, reg: archNormalizeReg(arch, insn.srcReg), sub: insn.srcSubReg },
      };
      const refined = refineCatalogBranch(arch, synthetic, testsZero ? "e" : "ne");
      if (refined === null) {
        return null;
      }
      refined.flags = saved;
      return refined;
    }
    if (insn.opName === "tbz" || insn.opName === "tbnz" || insn.opName === "b.al" || insn.opName === "b.nv") {
      return copyState(state);
    }
  }
  return refineCatalogBranch(arch, state, taken ? insn.condition : negateCondition(insn.condition));
}

function stepCatalogInsn(
  state: CatState,
  insn: DecodedInsn,
  contract: RoutineContract,
  maxStack: number,
  arch: ArchDescriptor,
  checkMemAndRet: boolean = true,
): { ok: true; state: CatState } | { ok: false; code: string; message: string } {
  if (checkMemAndRet) {
    const memErr = checkMemAccesses(insn, state, arch);
    if (memErr !== null) {
      return { ok: false, code: "illegal-memory-access", message: memErr };
    }
  }

  // Flag preservation applies to every instruction, including `sub rsp` / `add rsp`.
  if (
    insn.flagEffect !== "none" &&
    (contract.abi.preserves.indexOf("flags") >= 0 || contract.abi.clobbers.indexOf("flags") < 0)
  ) {
    return {
      ok: false,
      code: "clobber-violation",
      message: `modifies flags via ${insn.opName}, which contract declares in abi.preserves`,
    };
  }

  const next = copyState(state);

  if (insn.opClass === "push") {
    if (next.frameBytes > 0) {
      return { ok: false, code: "stack-imbalance", message: `push while a ${String(next.frameBytes)}-byte local frame is active` };
    }
    const reg = insn.readsRegs[0] ?? "";
    const idx = gprIdx(arch, reg);
    if (idx < 0 || reg === arch.stackReg) {
      return { ok: false, code: "stack-imbalance", message: `invalid push register ${reg}` };
    }
    const used = (next.pushed.length + 1) * arch.slotBytes + next.frameBytes;
    if (used > contract.abi.stack_bytes || used > maxStack) {
      return {
        ok: false,
        code: "stack-imbalance",
        message: `stack usage ${String(used)} B exceeds declared abi.stack_bytes (${String(contract.abi.stack_bytes)} B)`,
      };
    }
    next.pushed.push({ reg, val: copyRegVal(next.regs[idx] as CatRegVal) });
    return { ok: true, state: next };
  }

  if (insn.opClass === "pop") {
    if (next.frameBytes > 0) {
      return {
        ok: false,
        code: "stack-imbalance",
        message: `pop through an active ${String(next.frameBytes)}-byte local frame`,
      };
    }
    const reg = insn.writesRegs[0] ?? "";
    const idx = gprIdx(arch, reg);
    if (idx < 0 || reg === arch.stackReg) {
      return { ok: false, code: "stack-imbalance", message: `invalid pop register ${reg}` };
    }
    if (next.pushed.length === 0) {
      return { ok: false, code: "stack-imbalance", message: `pop ${reg} with empty saved-register stack` };
    }
    const top = next.pushed.pop() as SavedSlot;
    if (top.reg !== reg) {
      return {
        ok: false,
        code: "stack-imbalance",
        message: `pop ${reg} does not match saved register ${top.reg}`,
      };
    }
    next.regs[idx] = copyRegVal(top.val);
    if (flagsMentionReg(next.flags, reg)) next.flags = null;
    return { ok: true, state: next };
  }

  // Stack pointer adjustments: only a constant multiple-of-8 sub/add on the 64-bit stack
  // register, and no other write of it.
  if (insn.writesRegs.indexOf(arch.stackReg) >= 0) {
    const namesStackPointer =
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === arch.stackReg &&
      (insn.dstSubReg === null || insn.dstSubReg === "full64");
    if (
      namesStackPointer &&
      insn.opClass === "alu" &&
      (insn.opName === "sub" || insn.opName === "add") &&
      insn.srcReg === null &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      insn.immediate > 0 &&
      insn.immediate % arch.slotBytes === 0
    ) {
      next.flags = null;
      if (insn.opName === "sub") {
        const nextFrame = next.frameBytes + insn.immediate;
        const used = next.pushed.length * arch.slotBytes + nextFrame;
        if (used > contract.abi.stack_bytes || used > maxStack) {
          return {
            ok: false,
            code: "stack-imbalance",
            message: `sub ${arch.stackReg}, ${String(insn.immediate)} pushes stack to ${String(used)} B (contract limit ${String(contract.abi.stack_bytes)} B)`,
          };
        }
        next.frameBytes = nextFrame;
        return { ok: true, state: next };
      } else {
        if (next.frameBytes < insn.immediate) {
          return {
            ok: false,
            code: "stack-imbalance",
            message: `add ${arch.stackReg}, ${String(insn.immediate)} exceeds allocated local frame (${String(next.frameBytes)} B)`,
          };
        }
        next.frameBytes -= insn.immediate;
        return { ok: true, state: next };
      }
    }
    return { ok: false, code: "stack-imbalance", message: `untracked modification to ${arch.stackReg} via ${insn.opName}` };
  }

  if (insn.opClass === "ret") {
    if (next.pushed.length !== 0 || next.frameBytes !== 0) {
      return {
        ok: false,
        code: "stack-imbalance",
        message: `ret with unbalanced stack (${String(next.pushed.length * arch.slotBytes)} B saved, ${String(next.frameBytes)} B local frame)`,
      };
    }
    for (const saved of arch.calleeSaved) {
      const idx = gprIdx(arch, saved);
      const val = next.regs[idx] as CatRegVal;
      if (val.tag !== "saved" || val.origReg !== saved) {
        return {
          ok: false,
          code: "stack-imbalance",
          message: `callee-saved register ${saved} was not restored before ret`,
        };
      }
    }
    if (checkMemAndRet) {
      const retErr = checkReturnPostconditions(arch, next, contract);
      if (retErr !== null) {
        return { ok: false, code: retErr.code, message: retErr.message };
      }
    }
    return { ok: true, state: next };
  }

  const clobberErr = checkClobbers(insn, state, contract, arch);
  if (clobberErr !== null) {
    return { ok: false, code: "clobber-violation", message: clobberErr };
  }

  // Record XMM definitions
  for (const written of insn.writesRegs) {
    const xIdx = xmmIdx(arch, archNormalizeReg(arch, written));
    if (xIdx >= 0) next.xmmDefined[xIdx] = true;
  }

  // Invalidate flags mentioning written registers before updating flags
  for (const written of insn.writesRegs) {
    if (flagsMentionReg(next.flags, archNormalizeReg(arch, written))) {
      next.flags = null;
    }
  }

  const finishFlags = (): void => {
    if (insn.flagEffect === "clobber") {
      next.flags = null;
    } else if (insn.flagEffect === "cmp" || insn.flagEffect === "test" || insn.flagEffect === "zero_only") {
      next.flags = catFlagFactFor(arch, insn);
    }
    // Synchronize walking pointer invariants across any written counter register.
    for (let i = 0; i < next.regs.length; i++) {
      const rv = next.regs[i] as CatRegVal;
      if (rv.tag !== "ptr" || rv.walks.length === 0) continue;
      let changed = false;
      const kept: CatWalk[] = [];
      for (const walk of rv.walks) {
        let written = false;
        for (const w of insn.writesRegs) {
          if (archNormalizeReg(arch, w) === walk.reg) {
            written = true;
            break;
          }
        }
        if (!written) {
          kept.push(walk);
          continue;
        }
        changed = true;
        // Preserve walk only when `insn` applies an exact constant step to `walk.reg`.
        let step: number | null = null;
        if (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === walk.reg && (insn.dstSubReg === null || insn.dstSubReg === "full64" || insn.dstSubReg === "low32")) {
          if (insn.opName === "inc") step = 1;
          else if (insn.opName === "dec") step = -1;
          else if (insn.opName === "add" && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) step = insn.immediate;
          else if (insn.opName === "sub" && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) step = -insn.immediate;
        }
        if (step !== null) {
          const wIdx = gprIdx(arch, walk.reg);
          const pre = state.regs[wIdx] as CatRegVal;
          const post = next.regs[wIdx] as CatRegVal;
          if (pre.tag === "int" && post.tag === "int" && post.lo - pre.lo === step && post.hi - pre.hi === step) {
            const nextSum = walk.sum + step * walk.scale;
            if (nextSum >= -4096 && nextSum <= 4096) {
              kept.push({ reg: walk.reg, scale: walk.scale, sum: nextSum });
            }
          }
        }
      }
      if (changed) {
        next.regs[i] = { ...rv, walks: kept };
      }
    }
  };

  // Abstract transfer for GPR instructions
  const op = insn.opName;
  if (op === "mov" && insn.dstReg !== null) {
    let val: CatRegVal = { tag: "other" };
    if (insn.srcReg !== null) {
      val = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
    } else if (insn.memAccess.length > 0) {
      const w = (insn.memAccess[0] as { width: number }).width;
      if (w === 1) val = mkInt(0, 255);
      else if (w === 2) val = mkInt(0, 65535);
      else if (w === 4) val = mkInt(0, 0xffffffff);
    } else if (insn.immediateU32 !== null) {
      val = mkInt(insn.immediateU32, insn.immediateU32);
    } else if (insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) {
      val = mkInt(insn.immediate, insn.immediate);
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, val);
    finishFlags();
    if (insn.srcReg !== null) {
      // Copy walking-pointer relations when a full-value copy aliases a walk counter.
      const srcNorm = archNormalizeReg(arch, insn.srcReg);
      const dstNorm = archNormalizeReg(arch, insn.dstReg);
      const srcIdx = gprIdx(arch, srcNorm);
      const origSrc: CatRegVal = srcIdx >= 0 ? (state.regs[srcIdx] as CatRegVal) : { tag: "other" };
      if (
        srcNorm !== dstNorm &&
        val.tag === "int" &&
        origSrc.tag === "int" &&
        (insn.dstSubReg === null || insn.dstSubReg === "full64" || (insn.dstSubReg === "low32" && origSrc.hi <= 0xffffffff))
      ) {
        for (let i = 0; i < next.regs.length; i++) {
          const rv = next.regs[i] as CatRegVal;
          if (rv.tag !== "ptr" || rv.walks.length === 0) continue;
          const extra: CatWalk[] = [];
          for (const w of rv.walks) {
            if (w.reg === srcNorm) {
              extra.push({ reg: dstNorm, scale: w.scale, sum: w.sum });
            }
          }
          if (extra.length > 0) {
            const combined = copyCatWalks(rv.walks);
            for (const ew of extra) {
              let dup = false;
              for (const x of combined) {
                if (x.reg === ew.reg && x.scale === ew.scale && x.sum === ew.sum) {
                  dup = true;
                  break;
                }
              }
              if (!dup) combined.push(ew);
            }
            next.regs[i] = { ...rv, walks: combined };
          }
        }
      }
    }
    return { ok: true, state: next };
  }

  if (op === "movzx" && insn.dstReg !== null) {
    const mask = insn.srcWidth === 8 ? 255 : 65535;
    let val: CatRegVal = mkInt(0, mask);
    if (insn.srcReg !== null) {
      const sv = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
      if (sv.tag === "int" && sv.hi <= mask) val = sv;
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, val);
    finishFlags();
    return { ok: true, state: next };
  }

  if (op === "setcc" && insn.dstReg !== null) {
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, mkInt(0, 1));
    finishFlags();
    return { ok: true, state: next };
  }

  if (op === "cmovcc" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    const sv: CatRegVal = insn.srcReg !== null ? readGprSub(arch, state, insn.srcReg, insn.srcSubReg) : { tag: "other" };
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, joinRegVal(dv, sv, false));
    finishFlags();
    return { ok: true, state: next };
  }

  if (op === "lea" && insn.dstReg !== null && insn.memAccess.length === 1) {
    const access = insn.memAccess[0]!;
    let val: CatRegVal = { tag: "other" };
    if (access.base !== null) {
      const bIdx = gprIdx(arch, access.base);
      const baseVal = bIdx >= 0 ? (state.regs[bIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
      if (baseVal.tag === "ptr") {
        // Arithmetic on a nullable pointer drops region provenance.
        if (baseVal.nullable && (access.index !== null || access.disp !== 0)) {
          val = { tag: "other" };
        } else if (access.index === null) {
          const offLo = baseVal.offLo !== null ? baseVal.offLo + access.disp : null;
          const offHi = baseVal.offHi !== null ? baseVal.offHi + access.disp : null;
          const maxOffMinusSpan = baseVal.maxOffMinusSpan !== null ? baseVal.maxOffMinusSpan + access.disp : null;
          val = { ...copyRegVal(baseVal) as PtrRegVal, offLo, offHi, maxOffMinusSpan, walks: shiftCatWalks(baseVal.walks, access.disp) };
        } else if (access.scale === 1 && baseVal.offLo === 0 && baseVal.offHi === 0) {
          const iIdx = gprIdx(arch, access.index);
          const idxVal = iIdx >= 0 ? (state.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
          if (idxVal.tag === "int") {
            let maxOffMinusSpan: number | null = null;
            if (idxVal.relReg !== null && idxVal.relMaxOff !== null && baseVal.spanParamReg !== null && baseVal.spanScale === 1) {
              const pIdx = gprIdx(arch, baseVal.spanParamReg);
              const eqParam = pIdx >= 0 ? (state.paramEq[pIdx] ?? null) : null;
              if (idxVal.relReg === baseVal.spanParamReg || (eqParam !== null && idxVal.relReg === eqParam)) {
                maxOffMinusSpan = idxVal.relMaxOff + access.disp;
              }
            }
            val = {
              ...copyRegVal(baseVal) as PtrRegVal,
              offLo: idxVal.lo + access.disp,
              offHi: idxVal.hi + access.disp,
              maxOffMinusSpan,
              walks: [],
            };
          } else {
            val = { ...copyRegVal(baseVal) as PtrRegVal, offLo: null, offHi: null, maxOffMinusSpan: null, walks: [] };
          }
        } else {
          val = { ...copyRegVal(baseVal) as PtrRegVal, offLo: null, offHi: null, maxOffMinusSpan: null, walks: [] };
        }
      } else if (baseVal.tag === "int" && access.index === null) {
        const lo = baseVal.lo + access.disp;
        const hi = baseVal.hi + access.disp;
        const wLimit = widthMax(insn.opWidth);
        if (lo >= 0 && hi <= wLimit) {
          const align = Math.min(baseVal.align, exactAlign(access.disp));
          val = mkInt(
            lo,
            hi,
            baseVal.relReg,
            baseVal.relMaxOff !== null ? baseVal.relMaxOff + access.disp : null,
            align,
          );
        }
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, val);
    finishFlags();
    return { ok: true, state: next };
  }

  /*
   * AArch64 arithmetic is three-address: the instruction writes `Rd` and reads `Rn` and
   * `Rm` (or an immediate). The x86-64 rules below read the destination as an operand, so
   * an AArch64 instruction judged by them takes `sub x0, x0, x1` for the `sub eax, eax`
   * zeroing idiom and records a result the hardware never computes. These rules read the
   * two sources, apply the operand modifier the instruction puts on `Rm`, and take the
   * same-source shortcuts only when there is no modifier: `sub x0, x0, x1` is not the
   * zeroing idiom, and `eon x0, x0, x0` sets every bit rather than clearing the register.
   */
  if (
    arch.id === "linux-aarch64" &&
    insn.opClass === "alu" &&
    insn.dstReg !== null &&
    archNormalizeReg(arch, insn.dstReg) !== arch.stackReg
  ) {
    const srcSub = insn.opWidth === 32 ? "low32" : null;
    const width = insn.opWidth === 32 ? 32 : 64;
    const modifier = insn.src2Modifier === undefined ? null : insn.src2Modifier;
    const left: CatRegVal = insn.srcReg === null ? { tag: "other" } : readGprSub(arch, state, insn.srcReg, srcSub);
    let right: CatRegVal = { tag: "other" };
    if (insn.srcReg2 !== null) {
      right = applyCatalogModifier(readGprSub(arch, state, insn.srcReg2, srcSub), modifier, width);
    } else if (insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) {
      right = mkInt(insn.immediate, insn.immediate);
    }
    const rightExact: number | null = right.tag === "int" && right.lo === right.hi ? right.lo : null;
    const sameSources =
      modifier === null && insn.srcReg !== null && insn.srcReg2 !== null && insn.srcReg === insn.srcReg2;
    let res: CatRegVal = { tag: "other" };
    if (sameSources && (left.tag !== "int" || right.tag !== "int")) {
      // The same value on both sides with no modifier: these results do not depend on what
      // the value is, so they hold even when the register carries a pointer or an unknown.
      if (op === "sub" || op === "subs" || op === "eor" || op === "bic" || op === "bics") {
        res = mkInt(0, 0, null, null, MAX_ALIGN);
      } else if (op === "and" || op === "ands" || op === "orr") {
        res = left;
      } else if ((op === "eon" || op === "orn") && width === 32) {
        res = mkInt(0xffffffff, 0xffffffff);
      }
      // A 64-bit `eon`/`orn` of a value with itself sets every bit, which the tracked range
      // cannot hold: the result stays unknown.
    } else if (left.tag === "ptr" || right.tag === "ptr") {
      if (op === "add" || op === "adds") {
        if (left.tag === "ptr" && rightExact !== null) {
          res = shiftCatalogPtr(left, rightExact);
        } else if (right.tag === "ptr" && left.tag === "int" && left.lo === left.hi) {
          res = shiftCatalogPtr(right, left.lo);
        }
      } else if ((op === "sub" || op === "subs") && left.tag === "ptr" && rightExact !== null) {
        res = shiftCatalogPtr(left, -rightExact);
      }
    } else if (left.tag === "int" && right.tag === "int") {
      const bound = arm64AluBound(op, left, right, width, sameSources);
      if (bound !== null) {
        res = mkInt(bound.lo, bound.hi, null, null, bound.align);
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (
    arch.id === "linux-x86_64" &&
    (op === "xor" || op === "sub") &&
    insn.dstReg !== null &&
    insn.srcReg === insn.dstReg &&
    insn.opWidth >= 32
  ) {
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, mkInt(0, 0, null, null, MAX_ALIGN));
    finishFlags();
    return { ok: true, state: next };
  }

  if (
    arch.id === "linux-x86_64" &&
    (op === "add" || op === "sub" || op === "inc" || op === "dec") &&
    insn.dstReg !== null
  ) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    const delta =
      op === "inc"
        ? 1
        : op === "dec"
          ? -1
          : insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED
            ? op === "add"
              ? insn.immediate
              : -insn.immediate
            : null;
    let res: CatRegVal = { tag: "other" };
    if (dv.tag === "ptr") {
      if (dv.nullable && delta !== 0) {
        res = { tag: "other" };
      } else if (delta !== null) {
        const offLo = dv.offLo !== null && dv.offLo + delta >= 0 ? dv.offLo + delta : null;
        const offHi = dv.offHi !== null && dv.offHi + delta >= 0 && dv.offHi + delta <= MAX_TRACKED ? dv.offHi + delta : null;
        const maxOffMinusSpan = dv.maxOffMinusSpan !== null ? dv.maxOffMinusSpan + delta : null;
        res = offLo !== null ? { ...copyRegVal(dv) as PtrRegVal, offLo, offHi, maxOffMinusSpan, walks: shiftCatWalks(dv.walks, delta) } : { tag: "other" };
      } else {
        res = { ...copyRegVal(dv) as PtrRegVal, offLo: null, offHi: null, maxOffMinusSpan: null, walks: [] };
      }
    } else if (dv.tag === "int" && delta !== null) {
      const lo = dv.lo + delta;
      const hi = dv.hi + delta;
      const wLimit = widthMax(insn.opWidth);
      if (lo >= 0 && hi <= wLimit) {
        const align = Math.min(dv.align, exactAlign(delta));
        res = mkInt(lo, hi, dv.relReg, dv.relMaxOff !== null ? dv.relMaxOff + delta : null, align);
      }
    } else if (dv.tag === "int" && insn.srcReg !== null) {
      const sv = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
      if (sv.tag === "int") {
        const lo = op === "add" ? dv.lo + sv.lo : dv.lo - sv.hi;
        const hi = op === "add" ? dv.hi + sv.hi : dv.hi - sv.lo;
        const wLimit = widthMax(insn.opWidth);
        if (lo >= 0 && hi <= wLimit) {
          res = mkInt(lo, hi);
        }
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (op === "and" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = { tag: "other" };
    if (dv.tag === "int") {
      let hi = dv.hi;
      let relReg: string | null = null;
      let relMaxOff: number | null = null;
      let align = 1;
      if (insn.srcReg === null && insn.immediate !== null) {
        if (insn.immediate >= 0) {
          hi = Math.min(hi, insn.immediate);
        } else {
          // Negative mask `x & -2^k` clears low k bits and never increases unsigned value.
          let rest = -(insn.immediate + 1);
          let cleared = 0;
          let pow2 = rest >= 0;
          while (rest > 0) {
            if ((rest & 1) === 0) {
              pow2 = false;
              break;
            }
            rest = rest >>> 1;
            cleared += 1;
          }
          if (pow2 && cleared >= 1 && cleared <= 6) {
            align = 1 << cleared;
            relReg = dv.relReg;
            relMaxOff = dv.relMaxOff;
          }
        }
      }
      res = mkInt(0, hi, relReg, relMaxOff, align);
    } else if (insn.srcReg === null && insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) {
      res = mkInt(0, insn.immediate);
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (op === "shl" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = { tag: "other" };
    if (dv.tag === "int" && insn.immediate !== null && insn.immediate >= 0 && insn.immediate < insn.opWidth) {
      const f = Math.pow(2, insn.immediate);
      if (dv.hi * f <= widthMax(insn.opWidth)) {
        const align = Math.min(MAX_ALIGN, dv.align * f);
        res = mkInt(dv.lo * f, dv.hi * f, null, null, align);
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (op === "shr" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = { tag: "other" };
    if (dv.tag === "int") {
      if (insn.immediate !== null && insn.immediate > 0 && insn.immediate < insn.opWidth) {
        const f = Math.pow(2, insn.immediate);
        res = mkInt(Math.floor(dv.lo / f), Math.floor(dv.hi / f));
      } else {
        res = mkInt(0, dv.hi);
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (op === "cmp" || op === "test") {
    finishFlags();
    return { ok: true, state: next };
  }

  // Default: any written GPR becomes "other" (or 0..0xffffffff for 32-bit zero-extending writes).
  for (const written of insn.writesRegs) {
    const canon = archNormalizeReg(arch, written);
    const idx = gprIdx(arch, canon);
    if (idx >= 0) {
      if (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === canon && insn.dstSubReg === "low32") {
        next.regs[idx] = mkInt(0, 0xffffffff);
      } else {
        next.regs[idx] = { tag: "other" };
      }
    }
  }
  finishFlags();
  return { ok: true, state: next };
}

/** Monotone step direction of `insn` on `reg`: +1 increasing, -1 decreasing, 0 non-monotone. */
function catalogStepSign(arch: ArchDescriptor, insn: DecodedInsn, state: CatState | null, reg: string): number {
  if (insn.dstReg === null || archNormalizeReg(arch, insn.dstReg) !== reg) return 0;
  if (insn.dstSubReg !== null && insn.dstSubReg !== "full64" && insn.dstSubReg !== "low32") return 0;
  const val = state !== null ? (state.regs[gprIdx(arch, reg)] as CatRegVal) : ({ tag: "other" } as CatRegVal);
  const wide = insn.opWidth === 64 || (insn.opWidth === 32 && val.tag === "int" && val.hi <= 0x7fffffff);
  if (!wide) return 0;
  if (insn.opName === "inc") return 1;
  if (insn.opName === "dec") return -1;
  if (insn.opName === "add" && insn.srcReg === null && insn.immediate !== null && insn.immediate > 0 && insn.immediate <= 4096) {
    return 1;
  }
  if (insn.opName === "sub" && insn.srcReg === null && insn.immediate !== null && insn.immediate > 0 && insn.immediate <= 4096) {
    return -1;
  }
  if (insn.opName === "add" && insn.srcReg !== null && archNormalizeReg(arch, insn.srcReg) === reg && val.tag === "int" && val.lo >= 1) {
    return 1;
  }
  if (insn.opName === "lea" && insn.memAccess.length > 0) {
    const access = insn.memAccess[0]!;
    if (access.index === null && access.base !== null && archNormalizeReg(arch, access.base) === reg && access.disp !== 0 && Math.abs(access.disp) <= 4096) {
      return access.disp > 0 ? 1 : -1;
    }
  }
  return 0;
}

function checkLoops(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly (CatState | null)[],
  contract: RoutineContract,
): { ok: true } | { ok: false; code: string; message: string; insn: DecodedInsn } {
  if (contract.termination.kind === "straight_line" && cfg.loops.length > 0) {
    const header = insns[cfg.loops[0]!.header] as DecodedInsn;
    return {
      ok: false,
      code: "termination-mismatch",
      message: "contract declares straight_line termination, but machine code contains a loop",
      insn: header,
    };
  }

  // Group loops by header so multi-back-edge loops are certified jointly under one monotone
  // induction register, preventing opposing updates or arbitrary non-monotone writes.
  const headers: number[] = [];
  const byHeader = new Map<number, NaturalLoop[]>();
  for (const loop of cfg.loops) {
    let list = byHeader.get(loop.header);
    if (list === undefined) {
      list = [];
      byHeader.set(loop.header, list);
      headers.push(loop.header);
    }
    list.push(loop);
  }

  for (const header of headers) {
    const headerLoops = byHeader.get(header) as NaturalLoop[];
    const unionBody: number[] = [];
    for (const loop of headerLoops) {
      for (const idx of loop.body) {
        if (unionBody.indexOf(idx) < 0) unionBody.push(idx);
      }
    }

    // Every loop must have at least one exit edge leaving the union body.
    let hasExit = false;
    for (const idx of unionBody) {
      for (const succ of cfg.succ[idx] as number[]) {
        if (unionBody.indexOf(succ) < 0) {
          hasExit = true;
          break;
        }
      }
      if (hasExit) break;
    }
    if (!hasExit) {
      return {
        ok: false,
        code: "non-monotone-back-edge",
        message: "loop has no exit edge",
        insn: insns[(headerLoops[0] as NaturalLoop).back] as DecodedInsn,
      };
    }

    let certified = false;
    for (const reg of arch.gpr64) {
      if (reg === arch.stackReg) continue;
      let commonSign = 0;
      let ok = true;

      for (const idx of unionBody) {
        const insn = insns[idx] as DecodedInsn;
        let writes = false;
        for (const w of insn.writesRegs) {
          if (archNormalizeReg(arch, w) === reg) {
            writes = true;
            break;
          }
        }
        if (!writes) continue;
        const st = states[idx] ?? null;
        const sign = catalogStepSign(arch, insn, st, reg);
        if (sign === 0) {
          ok = false;
          break;
        }
        if (commonSign === 0) commonSign = sign;
        else if (commonSign !== sign) {
          ok = false;
          break;
        }
        if (st === null) {
          ok = false;
          break;
        }
        const beforeVal = st.regs[gprIdx(arch, reg)] as CatRegVal;
        if (beforeVal.tag !== "int") {
          ok = false;
          break;
        }
        if (sign < 0) {
          const decAmt =
            insn.opName === "dec"
              ? 1
              : insn.opName === "sub" && insn.immediate !== null
                ? insn.immediate
                : insn.opName === "lea" && insn.memAccess.length > 0
                  ? -(insn.memAccess[0] as { disp: number }).disp
                  : 1;
          if (beforeVal.lo < decAmt) {
            ok = false;
            break;
          }
        }
      }
      if (!ok || commonSign === 0) continue;

      // Every back edge of this header must have a single dominating monotone update and a
      // bounded value for `reg` on the back-edge branch.
      for (const loop of headerLoops) {
        let count = 0;
        let updateIdx = -1;
        for (const idx of loop.body) {
          const insn = insns[idx] as DecodedInsn;
          for (const w of insn.writesRegs) {
            if (archNormalizeReg(arch, w) === reg) {
              count += 1;
              updateIdx = idx;
            }
          }
        }
        if (count !== 1 || updateIdx < 0 || !dominates(cfg, updateIdx, loop.back)) {
          ok = false;
          break;
        }
        const backStateRaw = states[loop.back] ?? null;
        if (backStateRaw === null) {
          ok = false;
          break;
        }
        const backInsn = insns[loop.back] as DecodedInsn;
        let backState: CatState | null = backStateRaw;
        if (backInsn.opClass === "jcc" && backInsn.condition !== null) {
          const isTaken = backInsn.branchTarget === (insns[loop.header] as DecodedInsn).offset;
          backState = refineCatalogInsnBranch(arch, backStateRaw, backInsn, isTaken);
        }
        const backVal = backState === null ? null : (backState.regs[gprIdx(arch, reg)] as CatRegVal);
        const hiCap = commonSign < 0 ? MAX_TRACKED : WIDEN_CAP;
        if (backVal === null || backVal.tag !== "int" || backVal.hi > hiCap || backVal.lo < 0) {
          ok = false;
          break;
        }
      }

      if (ok) {
        certified = true;
        break;
      }
    }

    if (!certified) {
      return {
        ok: false,
        code: "non-monotone-back-edge",
        message: "loop has no bounded monotone induction register dominating every back edge",
        insn: insns[(headerLoops[0] as NaturalLoop).back] as DecodedInsn,
      };
    }
  }
  return { ok: true };
}

/**
 * The bundle's public cases, read from the file the manifest already sealed and run in the
 * isolated guest. A cases file that is not a list of cases is a refusal of the bundle's own
 * tests, never an empty suite that reads as a pass.
 */
function publicCases(
  dirPath: string | null,
  contract: RoutineContract,
  bytes: readonly number[],
  sealedFiles: ReadonlySet<string> | null = null,
  rootReal: string | null = null,
): CaseReport {
  if (dirPath === null) {
    return { executed: 0, skipped: 0, failed: 0, host: "", cases: [] };
  }
  // Security Review Finding 2: read `tests/public.json` ONLY if it is sealed in `manifest.files`
  // (never open unmanifested FIFOs/symlinks/oversized files on disk) and always via bounded contained read.
  if (sealedFiles !== null && !sealedFiles.has("tests/public.json")) {
    return {
      executed: 0,
      skipped: 0,
      failed: 0,
      host: "",
      cases: [{
        name: "tests/public.json",
        executed: false,
        ok: true,
        detail: "the bundle does not seal tests/public.json, so it has no public cases",
      }],
    };
  }
  const path = join(dirPath, "tests", "public.json");
  if (sealedFiles === null && existsSync(path) === false) {
    return {
      executed: 0,
      skipped: 0,
      failed: 0,
      host: "",
      cases: [{
        name: "tests/public.json",
        executed: false,
        ok: true,
        detail: "the bundle has no tests/public.json, so it has no public cases",
      }],
    };
  }
  let text: string;
  if (rootReal !== null) {
    const loaded = readContainedRegularFile(rootReal, path);
    if (loaded.ok === false) {
      return {
        executed: 0,
        skipped: 0,
        failed: 1,
        host: "",
        cases: [{
          name: "tests/public.json",
          executed: false,
          ok: false,
          detail: loaded.message,
        }],
      };
    }
    text = loaded.data.toString("utf8");
  } else {
    text = readFileSync(path, "utf8");
  }
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return {
      executed: 0,
      skipped: 0,
      failed: 1,
      host: "",
      cases: [{
        name: "tests/public.json",
        executed: false,
        ok: false,
        detail: "invalid JSON at offset " + String(parsed.offset) + ": " + parsed.message,
      }],
    };
  }
  return runPublicCases(contract.id, bytes, parsed.value, contract.target);
}

/** Runs full fail-closed static verification of a catalog bundle directory against its contract. */
export function verifyCatalogBundle(dirPath: string, runCases: boolean = true): CatalogVerifyReport {
  const validated = validateBundleDir(dirPath);
  if (validated.ok === false) {
    return fail(validated.code, validated.message, validated.id, validated.version);
  }

  const resolved = resolveSealedRoutinePaths(dirPath);
  if (resolved.ok === false) {
    return fail(resolved.code, resolved.message, validated.id, validated.version);
  }
  const contract = resolved.contract;
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  const parsedHex = parseHexInput(resolved.codeHexData.toString("utf8"));
  if (parsedHex.ok === false) {
    return fail("bad-hex", `${resolved.codeHexRelPath} parse failed: ${parsedHex.error.message}`, contract.id, contract.version);
  }
  const bytes: number[] = parsedHex.bytes;

  // Security Review Finding 2: read legacy `code.bin` ONLY when sealed in `manifest.files`
  // via the bounded contained-file reader (never open unmanifested FIFOs/oversized binaries on disk).
  if (resolved.sealedFiles.has(arch.codeBinFile)) {
    const binLoaded = readContainedRegularFile(resolved.rootReal, join(dirPath, arch.codeBinFile));
    if (binLoaded.ok === false) {
      return fail("contract-violation", binLoaded.message, contract.id, contract.version);
    }
    const binBuf = binLoaded.data;
    if (binBuf.length !== bytes.length) {
      return fail("catalog-digest-mismatch", `${arch.codeBinFile} length disagrees with ${resolved.codeHexRelPath}`, contract.id, contract.version);
    }
    for (let i = 0; i < bytes.length; i++) {
      if ((binBuf[i] as number) !== bytes[i]) {
        return fail("catalog-digest-mismatch", `${arch.codeBinFile} disagrees with ${resolved.codeHexRelPath} at byte ${String(i)}`, contract.id, contract.version);
      }
    }
  }

  return verifyContractBytes(contract, bytes, runCases ? dirPath : null, resolved.sealedFiles, resolved.rootReal);
}

/**
 * Verifies the bytes of one routine against a contract, with no bundle around them.
 *
 * `dirPath` names the bundle the routine and contract came from when there is one. A
 * contract and a hex string supplied on the command line have none, so their public cases
 * are not run.
 */
export function verifyContractBytes(
  contract: RoutineContract,
  bytes: readonly number[],
  dirPath: string | null = null,
  sealedFiles: ReadonlySet<string> | null = null,
  rootReal: string | null = null,
): CatalogVerifyReport {
  if (bytes.length > MAX_CATALOG_CODE_BYTES) {
    return fail(
      "capacity-overflow",
      `bundle code (${String(bytes.length)} B) exceeds ${String(MAX_CATALOG_CODE_BYTES)}-byte limit`,
      contract.id,
      contract.version,
    );
  }
  if (bytes.length !== contract.code_bytes) {
    return fail(
      "catalog-digest-mismatch",
      `code is ${String(bytes.length)} bytes, contract declares ${String(contract.code_bytes)}`,
      contract.id,
      contract.version,
    );
  }
  const codeBuf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    codeBuf[i] = bytes[i] as number;
  }
  const actualSha256 = sha256Buffer(codeBuf);
  if (actualSha256 !== contract.code_sha256) {
    return fail(
      "catalog-digest-mismatch",
      `code digest (${actualSha256}) disagrees with contract.code_sha256 (${contract.code_sha256})`,
      contract.id,
      contract.version,
    );
  }
  const arch = archById(contract.target) ?? DEFAULT_ARCH;

  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: decoded.message,
      id: contract.id,
      version: contract.version,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      facts: null,
    };
  }
  const insns = decoded.insns;

  // Profile verdict and no-external-call / no-uncertified-indirect-jump enforcement
  let syscallCount = 0;
  for (const insn of insns) {
    if (insn.opClass === "call") {
      return fail("external-call-not-allowed", "catalog bundles must not contain external call instructions", contract.id, contract.version, insn);
    }
    if (insn.opClass === "jmp_indirect") {
      return fail(
        "opcode-not-allowed",
        "catalog bundles must not contain uncertified indirect jump instructions",
        contract.id,
        contract.version,
        insn,
      );
    }
    if (insn.opClass === "syscall") {
      syscallCount += 1;
      if (contract.verification_mode === "audited_syscall_primitive") {
        if (arch.id === "linux-aarch64" && insn.immediate !== 0) {
          return fail(
            "opcode-not-allowed",
            "linux-aarch64 audited_syscall_primitive bundles may only issue svc #0",
            contract.id,
            contract.version,
            insn,
          );
        }
        continue;
      }
    }
    const verdict = profileVerdictForArch(arch, contract.isa_profile, insn);
    if (verdict.ok === false) {
      return fail(verdict.code, verdict.message, contract.id, contract.version, insn);
    }
  }

  if (contract.verification_mode === "audited_syscall_primitive" && syscallCount === 0) {
    return fail(
      "contract-violation",
      "audited_syscall_primitive bundle must contain at least one syscall instruction",
      contract.id,
      contract.version,
    );
  }

  const cross = crossCheckForArch(arch, bytes, insns);
  if (cross.ok === false) {
    return fail(cross.code, cross.message, contract.id, contract.version);
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  for (const entryOff of contract.allowed_entry_offsets) {
    if (!indexOf.has(entryOff)) {
      return fail(
        "entry-into-interior",
        `allowed_entry_offsets contains offset ${String(entryOff)}, which is not a decoded instruction boundary`,
        contract.id,
        contract.version,
      );
    }
  }

  if (contract.verification_mode === "audited_syscall_primitive") {
    for (const insn of insns) {
      for (const mem of insn.memAccess) {
        if (mem.ripRelative || mem.base === null) {
          return fail("illegal-memory-access", "RIP-relative or absolute addressing is not allowed", contract.id, contract.version, insn);
        }
      }
    }
    return {
      ok: true,
      code: "audited-syscall-verified",
      message: "audited syscall primitive verified",
      id: contract.id,
      version: contract.version,
      offset: null,
      bytesHex: null,
      facts: {
        bytes: bytes.length,
        instructions: insns.length,
        loops: 0,
        stackBytes: contract.abi.stack_bytes,
        isaProfile: contract.isa_profile,
        verificationMode: contract.verification_mode,
        oracleName: cross.oracle,
      },
      cases: publicCases(dirPath, contract, bytes),
    };
  }

  const cfgRes = buildCfg(insns, indexOf, bytes.length);
  if (cfgRes.ok === false) {
    return {
      ok: false,
      code: cfgRes.violation.code,
      message: cfgRes.violation.message,
      id: contract.id,
      version: contract.version,
      offset: cfgRes.violation.offset,
      bytesHex: cfgRes.violation.bytesHex,
      facts: null,
    };
  }
  const cfg = cfgRes.cfg;

  const isBackEdge = (from: number, to: number): boolean => {
    for (const loop of cfg.loops) {
      if (loop.back === from && loop.header === to) return true;
    }
    return false;
  };

  const profile = profileForContract(contract);
  const lengthParamIndices: number[] = [];
  const paramMax: number[] = [];
  for (let i = 0; i < arch.gprCount; i++) paramMax.push(MAX_TRACKED);
  for (const param of contract.abi.params) {
    if (param.kind === "int" && param.min >= 0) {
      const pIdx = gprIdx(arch, param.reg);
      if (pIdx >= 0) {
        if (isWideU64Param(param.width, param.max)) {
          paramMax[pIdx] = Number.MAX_SAFE_INTEGER;
        } else {
          const declared = limitValue(param.max, profile);
          const clamp = widthMax(param.width);
          paramMax[pIdx] = declared < clamp ? declared : clamp;
        }
      }
    }
  }
  for (const param of contract.abi.params) {
    if (param.kind === "ptr" || param.kind === "struct_ptr") {
      const span = parseSpanSpec(param.span_bytes, new Map<string, number>());
      if (span.spanParamReg !== null) {
        const pIdx = gprIdx(arch, span.spanParamReg);
        if (pIdx >= 0 && lengthParamIndices.indexOf(pIdx) < 0) {
          lengthParamIndices.push(pIdx);
        }
      }
    }
  }

  // Forward multi-region abstract interpretation with an RPO min-heap worklist, intervals,
  // normalization, and branch refinement
  const states: (CatState | null)[] = [];
  for (let i = 0; i < insns.length; i++) states.push(null);
  const rpoRank = new Int32Array(cfg.n);
  for (let k = 0; k < cfg.rpo.length; k++) {
    rpoRank[cfg.rpo[k] as number] = k;
  }
  const heap = new Int32Array(cfg.n);
  const inWork = new Uint8Array(cfg.n);
  let heapSize = 0;

  const pushWork = (node: number): void => {
    const rank = rpoRank[node] as number;
    if (inWork[rank] !== 0) {
      return;
    }
    inWork[rank] = 1;
    let pos = heapSize;
    heapSize += 1;
    while (pos > 0) {
      const parent = (pos - 1) >> 1;
      const parentRank = heap[parent] as number;
      if (parentRank <= rank) {
        break;
      }
      heap[pos] = parentRank;
      pos = parent;
    }
    heap[pos] = rank;
  };

  const popWork = (): number => {
    const topRank = heap[0] as number;
    inWork[topRank] = 0;
    heapSize -= 1;
    if (heapSize > 0) {
      const last = heap[heapSize] as number;
      let pos = 0;
      while (true) {
        const left = (pos << 1) + 1;
        if (left >= heapSize) {
          break;
        }
        const right = left + 1;
        let child = left;
        let childRank = heap[left] as number;
        if (right < heapSize && (heap[right] as number) < childRank) {
          child = right;
          childRank = heap[right] as number;
        }
        if (last <= childRank) {
          break;
        }
        heap[pos] = childRank;
        pos = child;
      }
      heap[pos] = last;
    }
    return cfg.rpo[topRank] as number;
  };

  const entryIndices: number[] = [];
  for (const entryOff of contract.allowed_entry_offsets) {
    const idx = indexOf.get(entryOff) as number;
    entryIndices.push(idx);
    states[idx] = normalizeCatState(arch, entryStateFor(contract, arch), lengthParamIndices, paramMax);
    pushWork(idx);
  }

  const deliver = (from: number, succ: number, incomingRaw: CatState): CatalogVerifyReport | null => {
    const incoming = normalizeCatState(arch, incomingRaw, lengthParamIndices, paramMax);
    const prev = states[succ];
    if (prev === null || prev === undefined) {
      states[succ] = incoming;
      pushWork(succ);
      return null;
    }
    const joined = joinStates(prev, incoming, isBackEdge(from, succ));
    if (joined.ok === false) {
      return fail("stack-imbalance", joined.message, contract.id, contract.version, insns[succ] as DecodedInsn);
    }
    const normalized = normalizeCatState(arch, joined.state, lengthParamIndices, paramMax);
    if (joined.changed) {
      states[succ] = normalized;
      pushWork(succ);
    }
    return null;
  };

  let peakStack = 0;
  let steps = 0;
  const maxSteps = insns.length * 64 + 256;
  while (heapSize > 0) {
    steps += 1;
    if (steps > maxSteps) {
      return fail("analysis-limit", "fixed-point analysis did not converge", contract.id, contract.version);
    }
    const idx = popWork();
    const state = states[idx];
    if (state === null || state === undefined) continue;
    const insn = insns[idx] as DecodedInsn;

    // Defer memory and return postcondition checks until after descending narrowing so
    // constant-bounded bottom-tested loops can narrow from WIDEN_CAP back to their guard.
    const stepped = stepCatalogInsn(state, insn, contract, MAX_CATALOG_STACK_BYTES, arch, false);
    if (stepped.ok === false) {
      return fail(stepped.code, stepped.message, contract.id, contract.version, insn);
    }
    const usedStack = stepped.state.pushed.length * arch.slotBytes + stepped.state.frameBytes;
    if (usedStack > peakStack) peakStack = usedStack;

    if (insn.opClass === "jcc" && insn.condition !== null) {
      const taken = refineCatalogInsnBranch(arch, stepped.state, insn, true);
      const fall = refineCatalogInsnBranch(arch, stepped.state, insn, false);
      for (const succ of cfg.succ[idx] as number[]) {
        const succOff = (insns[succ] as DecodedInsn).offset;
        const isTaken = insn.branchTarget !== null && succOff === insn.branchTarget;
        const isFall = !insn.terminates && succ === idx + 1;
        if (isTaken && taken !== null) {
          const problem = deliver(idx, succ, taken);
          if (problem !== null) return problem;
        }
        if (isFall && fall !== null) {
          const problem = deliver(idx, succ, fall);
          if (problem !== null) return problem;
        }
      }
      continue;
    }

    for (const succ of cfg.succ[idx] as number[]) {
      const problem = deliver(idx, succ, stepped.state);
      if (problem !== null) return problem;
    }
  }

  // Sound synchronous descending narrowing (`S_{k+1} = F(S_k)`): each pass computes every
  // instruction's incoming state solely from the previous pass's complete post-fixpoint
  // `states`, so every iterate remains a sound post-fixpoint (F(S_k) <= S_k) while
  // recovering tight loop-header bounds from back-edge guards (e.g. `cmp ecx, 32; jb`).
  const maxNarrowPasses = insns.length < 24 ? insns.length : 24;
  for (let pass = 0; pass < maxNarrowPasses; pass++) {
    const narrowed: (CatState | null)[] = [];
    for (let i = 0; i < insns.length; i++) narrowed.push(null);
    for (const idx of entryIndices) {
      narrowed[idx] = normalizeCatState(arch, entryStateFor(contract, arch), lengthParamIndices, paramMax);
    }
    const pushNarrow = (succ: number, incomingRaw: CatState): void => {
      const incoming = normalizeCatState(arch, incomingRaw, lengthParamIndices, paramMax);
      const prev = narrowed[succ];
      if (prev === null || prev === undefined) {
        narrowed[succ] = incoming;
        return;
      }
      const joined = joinStates(prev, incoming, false);
      if (joined.ok) {
        narrowed[succ] = normalizeCatState(arch, joined.state, lengthParamIndices, paramMax);
      }
    };
    for (let idx = 0; idx < insns.length; idx++) {
      const st = states[idx];
      if (st === null || st === undefined) continue;
      const insn = insns[idx] as DecodedInsn;
      const stepped = stepCatalogInsn(st, insn, contract, MAX_CATALOG_STACK_BYTES, arch, false);
      if (stepped.ok === false) continue;
      if (insn.opClass === "jcc" && insn.condition !== null) {
        const taken = refineCatalogInsnBranch(arch, stepped.state, insn, true);
        const fall = refineCatalogInsnBranch(arch, stepped.state, insn, false);
        for (const succ of cfg.succ[idx] as number[]) {
          const succOff = (insns[succ] as DecodedInsn).offset;
          const isTaken = insn.branchTarget !== null && succOff === insn.branchTarget;
          const isFall = !insn.terminates && succ === idx + 1;
          if (isTaken && taken !== null) pushNarrow(succ, taken);
          if (isFall && fall !== null) pushNarrow(succ, fall);
        }
      } else {
        for (const succ of cfg.succ[idx] as number[]) {
          pushNarrow(succ, stepped.state);
        }
      }
    }
    let anyChanged = false;
    for (let idx = 0; idx < insns.length; idx++) {
      const nextSt = narrowed[idx];
      const prevSt = states[idx];
      if (nextSt !== null && nextSt !== undefined) {
        if (prevSt === null || prevSt === undefined) {
          states[idx] = nextSt;
          anyChanged = true;
        } else {
          // Verify equality across regs/paramMin before deciding convergence.
          let diff = false;
          for (let r = 0; r < prevSt.regs.length; r++) {
            if (!regValEqual(prevSt.regs[r] as CatRegVal, nextSt.regs[r] as CatRegVal)) {
              diff = true;
              break;
            }
          }
          if (!diff) {
            for (let r = 0; r < prevSt.paramMin.length; r++) {
              if (prevSt.paramMin[r] !== nextSt.paramMin[r] || prevSt.paramEq[r] !== nextSt.paramEq[r]) {
                diff = true;
                break;
              }
            }
          }
          if (diff) {
            states[idx] = nextSt;
            anyChanged = true;
          }
        }
      }
    }
    if (!anyChanged) break;
  }

  // Final fail-closed verification of every reachable instruction's memory accesses,
  // stack/clobber invariants, and return postconditions on the converged post-fixpoint.
  for (let idx = 0; idx < insns.length; idx++) {
    const st = states[idx];
    if (st === null || st === undefined) continue;
    const insn = insns[idx] as DecodedInsn;
    const checked = stepCatalogInsn(st, insn, contract, MAX_CATALOG_STACK_BYTES, arch, true);
    if (checked.ok === false) {
      return fail(checked.code, checked.message, contract.id, contract.version, insn);
    }
  }

  const loopRes = checkLoops(arch, insns, cfg, states, contract);
  if (loopRes.ok === false) {
    return fail(loopRes.code, loopRes.message, contract.id, contract.version, loopRes.insn);
  }

  const cases = publicCases(dirPath, contract, bytes, sealedFiles, rootReal);
  if (cases.failed > 0) {
    let detail = "";
    for (const outcome of cases.cases) {
      if (outcome.ok === false) {
        detail = outcome.name + ": " + outcome.detail;
        break;
      }
    }
    return {
      ok: false,
      code: "case-failed",
      message: detail === "" ? "a public case disagreed with the bundle" : detail,
      id: contract.id,
      version: contract.version,
      offset: null,
      bytesHex: null,
      facts: null,
      cases,
    };
  }

  return {
    ok: true,
    code: "verified",
    message: dirPath === null ? "verified against its contract" : "catalog bundle statically verified against contract",
    id: contract.id,
    version: contract.version,
    offset: null,
    bytesHex: null,
    facts: {
      bytes: bytes.length,
      instructions: insns.length,
      loops: cfg.loops.length,
      stackBytes: peakStack,
      isaProfile: contract.isa_profile,
      verificationMode: contract.verification_mode,
      oracleName: cross.oracle,
    },
    cases,
  };
}
