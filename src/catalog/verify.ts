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
import { lstatSync, realpathSync } from "node:fs";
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
  defaultProfileForArch,
  profileByIdForArch,
  profileVerdictForArch,
} from "../arch/dispatch.ts";
import { profileScope, type ProfileScope } from "../verify/isa-policy.ts";
import type { Arm64OperandModifier, DecodedInsn } from "../arch/insn.ts";
import { verifyStructure } from "../verify/bounds.ts";
import { buildCfg, dominates, type Cfg, type NaturalLoop } from "../verify/cfg.ts";
import type { CallContext, CallTarget } from "../verify/calls.ts";
import { limitValue } from "../verify/contract-check.ts";
import {
  MAX_TRACKED,
  WIDEN_CAP,
  emptyFrame,
  intVal,
  noWritten,
  topVal,
  type FlowState,
  type RegBound,
  type RegVal,
} from "../verify/domain.ts";
import { verifyBoundedRecursion } from "../verify/recursion.ts";
import { LEAF_PROFILE, SIMD_PROFILE, type LeafProfile } from "../verify/isa-profile.ts";
import {
  discoverJumpTables,
  findArm64RoDataTargetForSpans,
  verifyJumpTableCfgPostFlow,
  type CertifiedJumpTable,
  type JumpTableContext,
} from "../verify/jump-tables.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import {
  MAX_INTRA_HELPER_EVALS,
  calleeEntryStackResidue,
  makeSyntheticHelperCallTarget,
  partitionIntraBundleCalls,
  type IntraBundlePartition,
  type IntraSubroutine,
} from "./intra-calls.ts";
import {
  clampAlign,
  effectiveMemAlign,
  gcdAlign,
  isValidRequiredAlign,
  MAX_ALIGN,
  defaultEntryStackResidue,
  stackAccessAlign,
  type EntryStackResidue,
} from "../verify/align.ts";
import { negateCondition } from "../verify/cond.ts";
import { arm64AluBound, arm64ModifierBound } from "./alu.ts";
import { CLOSURE_FILENAME, verifyClosureBundle, type ClosureVerifyOk } from "./closure.ts";
import { runPublicCases, type CaseReport } from "./execute.ts";
import { parseJson } from "./json.ts";
import {
  findShadowedParamRegister,
  validateContract,
  type ContractReturn,
  type RoutineContract,
  type SpanExpr,
} from "./schema.ts";
import {
  makeRatio,
  maxDigits10,
  polyAdd,
  polyAddConst,
  polyConst,
  polyConstValue,
  polyEqual,
  polyGuaranteedNonNeg,
  polyMul,
  polyProvesLeq,
  polyScale,
  polySub,
  polyVar,
  ratioAdd,
  ratioShr,
  spanExprToPoly,
  type Poly,
  type PolyIneq,
  type RatioBound,
} from "./sym.ts";
import { resolveBundleFileOnDisk } from "./layout.ts";
import {
  readBundleSealedFile,
  readContainedRegularFile,
  resolveSealedRoutinePaths,
  resolveSealedWasmRoutinePaths,
  sha256Buffer,
  validateBundleDir,
} from "./validate.ts";
import {
  checkWasmModuleMatchesContract,
  contractWasmFeatures,
  deriveWasmEntryPrecondition,
  deriveWasmEntryPreconditionsByExport,
  intersectWasmProfileWithContract,
} from "./wasm-contract.ts";
import { normalizeWasmFeatures, wasmFeatureList, type WasmFeatureSet } from "../wasm/types.ts";
import { runWasmPublicCases } from "./wasm-cases.ts";
import { decodeWasmModule } from "../wasm/decode.ts";
import { wasmProfileById } from "../wasm/targets.ts";
import { validateWasmModuleBytes } from "../wasm/validate.ts";
import {
  verifyWasmModuleLeaf,
  type WasmMemorySubRegion,
  type WasmModuleVerifyOptions,
} from "../wasm/verify-leaf.ts";

export type CatalogVerifyFacts = {
  bytes: number;
  instructions: number;
  loops: number;
  stackBytes: number;
  isaProfile: string;
  verificationMode: string;
  oracleName: string;
  maxRecursionDepth?: number;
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
  /** Set to `"verify-only"` when the bundle's profile is excluded from project, ELF, and functional prove flows. */
  scope?: ProfileScope;
  /** Set to `false` for verify-only profiles (`zerolang-avx512-v1`). */
  project_and_prove_supported?: boolean;
  /** Present when a `kind: "set"` bundle with `closure.json` was verified via `verifyClosureBundle`. */
  closure?: ClosureVerifyOk;
};

type CatWalk = {
  reg: string;
  scale: number;
  sum: number;
};

type SymPtrWalk = {
  counterReg: string;
  initPoly: Poly;
  stridePoly: Poly;
};

type SymPtrWalk2D = {
  outerReg: string;
  innerReg: string;
  outerStridePoly: Poly;
  innerStride: number;
  initConst: number;
  /** True after `inc outerReg` (when `innerReg == outerStridePoly`) until `innerReg` is reset to 0. */
  awaitingInnerReset: boolean;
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
  structType: string | null;
  spanPoly: Poly | null;
  offPoly: Poly | null;
  offMaxPoly: Poly | null;
  symWalks: SymPtrWalk[];
  symWalks2D: SymPtrWalk2D[];
  arenaStructParam: string | null;
  /** Exact cursor value identity (`insn.offset + 1` at load/align) bound to `arena_end` proofs. */
  arenaCursorId: number | null;
  /** Proven power-of-two mask ID (`"pow2:..."`) added by `add cur, mask` awaiting matching `and cur, ~mask`. */
  arenaAlignMask: string | null;
  arenaAlignOverflowOk: boolean;
  /** Declared base alignment of the underlying pointer parameter (power of two in `[1, 64]`). */
  baseAlign: number;
  /** Proven power-of-two divisor of `ptr - base` (in `[1, 64]`). */
  offAlign: number;
  /** Proven power-of-two divisor of runtime address `ptr` (in `[1, 64]`). */
  absAlign: number;
};

type ArenaEndRegVal = {
  tag: "arena_end";
  /** Exact `arenaCursorId` of the cursor used in `add end, size`. */
  cursorId: number;
  arenaStructParam: string;
  spanParamReg: string;
  spanScale: number;
  overflowOk: boolean;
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
  /** Exact polynomial expression over entry parameters / runtime positive symbols. */
  symExact: Poly | null;
  /** Upper-bound polynomial expression (`val <= symMax`). */
  symMax: Poly | null;
  /** Set when `val == param(pow2MaskOf) - 1` and `pow2MaskOf` is proven a power of 2. */
  pow2MaskOf: string | null;
  /** Proven power-of-two mask ID (`"pow2:..."`) when `val == ~(2^k - 1)` after `not` of that mask. */
  notPow2MaskOf: string | null;
  /** Deterministic snapshot ID for rational/div10 tracking. */
  ratioId: number | null;
  /** Rational upper bound `val <= (num / den) * base(baseId)`. */
  ratio: RatioBound | null;
  /** Register `cl` when `val <= (4/5) * (1 - 2^-v(cl)) * base(ratioId)`. */
  geomShiftReg: string | null;
  /** `ratioId` of value `x` when proven `val <= floor(x / 10)`. */
  div10Of: number | null;
  /** `ratioId` of value `x` when proven `val == 5 * q` for some `q` with `q.div10Of === id`. */
  mul5Of: number | null;
  /** `ratioId` of value `x` when proven `val == 10 * q` for some `q` with `q.div10Of === id`. */
  mul10Of: number | null;
  /** `ratioId` of value `x` when proven `val == x - 10 * q >= 0` for some `q` with `q.div10Of === id`. */
  rem10Of: number | null;
  /** Proven upper bound on base-10 digits (0..20) when `val` is a wide u64/i64 or narrow int. */
  maxDigits10: number | null;
  /** Stack offset this value was loaded from (for guarded conditional stack slot facts). */
  fromStackDisp: number | null;
};

type SavedRegVal = {
  tag: "saved";
  origReg: string;
};

type Neg64RegVal = {
  tag: "neg64";
};

type OtherRegVal = {
  tag: "other";
};

type CatRegVal = PtrRegVal | ArenaEndRegVal | IntRegVal | SavedRegVal | Neg64RegVal | OtherRegVal;

type SavedSlot = {
  reg: string;
  val: CatRegVal;
};

type StackSlotVal = {
  width: number;
  val: CatRegVal;
};

type CondSlotFact = {
  guardDisp: number;
  targetDisp: number;
  width: number;
  val: CatRegVal;
};

type XmmFloatBound = {
  lo: number;
  hi: number;
  nonNan: boolean;
  symMax: Poly | null;
};

type AffineCap =
  | { kind: "linear"; regA: string; coeffA: number; regB: string; coeffB: number; maxSum: number }
  | { kind: "linearLo"; regA: string; coeffA: number; regB: string; coeffB: number; minSum: number }
  | { kind: "digits"; countReg: string; valReg: string; valId: number; maxSum: number; outerReg: string | null; outerCoeff: number; awaitingNonZero: boolean; valClobbered: boolean };

type HighZeroScan = {
  valReg: string;
  shiftReg: string;
  bits: number;
  /** Proven: every bit of `valReg` at position >= `shiftReg + aboveOffset` is 0. */
  aboveOffset: number;
};

type RegAliasFact = { dst: string; src: string };
type ShrByClFact = { dstReg: string; valReg: string };

type PendingSubImmCap = {
  regA: string;
  coeffA: number;
  regB: string;
  coeffB: number;
  preMaxSum: number;
  target: string;
  coeff: number;
};

type CatFlagFact =
  | { kind: "cmp"; width: number; lhsReg: string; lhsSub: string | null; rhsReg: string | null; rhsSub: string | null; rhsImm: number | null; rhsSlotVal: IntRegVal | null }
  | { kind: "testSelf"; width: number; reg: string; sub: string | null }
  | { kind: "zeroFlag"; width: number; reg: string; sub: string | null }
  | { kind: "subImm"; width: number; reg: string; imm: number; nonNegHi: number | null; nonNegAlign?: number; subFromAlignedNonNeg?: boolean; pendingLinear?: PendingSubImmCap[] }
  | { kind: "testPow2"; maskReg: string; valReg: string; id: number }
  | { kind: "testShrMask"; valReg: string; shiftReg: string; bits: number }
  | { kind: "carryAdd"; reg: string; isArenaAlign: boolean; isArenaEnd: boolean }
  | { kind: "cmpArenaEnd"; lhsReg: string; arenaStructParam: string }
  | { kind: "ucomiss"; lhsXmm: number; rhsXmm: number };

type CatState = {
  regs: CatRegVal[];
  pushed: SavedSlot[];
  frameBytes: number;
  flags: CatFlagFact | null;
  xmmDefined: boolean[];
  xmmBounds: (XmmFloatBound | null)[];
  /** Per-GPR-index lower bound proven on each length parameter register. */
  paramMin: number[];
  /** Per-GPR-index aliased length parameter proven equal on this path (e.g. `cmp rsi, rcx; je`). */
  paramEq: (string | null)[];
  /** Local stack frame spill slots keyed by byte offset from current `rsp`. */
  stackSlots: Map<number, StackSlotVal>;
  /** Guarded conditional stack slot facts (`slot[guardDisp] != 0 => slot[targetDisp] holds val`). */
  condSlots: CondSlotFact[];
  /** Proven non-negative polynomial inequalities (`diff >= 0`). */
  ineqs: PolyIneq[];
  /** Proven linear/digit-budget register caps. */
  affineCaps: AffineCap[];
  /** True once any non-stack memory write may have modified an `arena_v1` descriptor. */
  arenaDescWritten: boolean;
  /** Entry stack residue derived from `contract.abi.stack_align`. */
  entryStackResidue: EntryStackResidue;
  /** Active 64-bit register copy alias (`mov dst, src`) for leading-zero shift scans. */
  regAlias: RegAliasFact | null;
  /** Active `shr dst, cl` result (`dst == valReg >> cl`) for masked-chunk zero scans. */
  shrByCl: ShrByClFact | null;
  /** Proven inductive upper-zero-bits invariant on a 64-bit register being chunk-scanned. */
  highZeroScan: HighZeroScan | null;
};

/** Synthetic 4 KiB-aligned base VA used for standalone catalog PC-relative rodata and jump-table verification. */
export const CATALOG_PC_REL_CODE_VA = 0x1_0000_0000;

type CatalogRodataCtx = {
  readonly codeVa: number;
  readonly rodataVa: number;
  readonly rodataBase: number;
  readonly bytes: number;
  readonly align: number;
};

type CatalogRoDataDef = {
  readonly offset: number;
  readonly align: number;
};

type HelperEvalCacheEntry = {
  readonly entryState: CatState;
  readonly checkMemAndRet: boolean;
  readonly maxStack: number;
  readonly callerSavedKey: string;
  readonly result:
    | { readonly ok: true; readonly retState: CatState; readonly peakStack: number; readonly loops: number }
    | { readonly ok: false; readonly code: string; readonly message: string; readonly insn: DecodedInsn | null };
};

type CatIntraCallCtx = {
  readonly partition: IntraBundlePartition;
  readonly profile: LeafProfile;
  readonly byteLength: number;
  readonly helperCfgs: ReadonlyMap<number, Cfg>;
  readonly helperCache: Map<number, HelperEvalCacheEntry[]>;
  readonly helperMaxStack: Map<number, number>;
  readonly helperMaxLoops: Map<number, number>;
  readonly helperVerifiedChecked: Set<number>;
  evalCount: number;
  peakStack: number;
  readonly isHelper: boolean;
  readonly callerSavedRegs: ReadonlySet<string> | null;
};

type VerifyAux = {
  thresholds: readonly number[];
  rodataCtx?: CatalogRodataCtx | null;
  roDataDefs?: ReadonlyMap<number, CatalogRoDataDef>;
  codeBaseLeaOffsets?: ReadonlySet<number>;
  intra?: CatIntraCallCtx | null;
};

const MAX_CATALOG_CODE_BYTES = 4096;
const MAX_CATALOG_STACK_BYTES = 512;

/**
 * Sentinel representing an unbounded upper integer limit (`> MAX_TRACKED`, e.g. wide u64).
 * Any arithmetic touching `UNBOUNDED_HI` MUST stay `UNBOUNDED_HI` — never subtract, add,
 * multiply, shift, or align-round it into a finite value `< UNBOUNDED_HI`!
 */
const UNBOUNDED_HI = Number.MAX_SAFE_INTEGER;
const MAX_FINITE_LO = UNBOUNDED_HI - 1;

function isFiniteHi(v: number): boolean {
  return Number.isSafeInteger(v) && v < UNBOUNDED_HI;
}

function hiAdd(a: number, b: number): number {
  if (!isFiniteHi(a) || !isFiniteHi(b)) return UNBOUNDED_HI;
  const s = a + b;
  return isFiniteHi(s) ? s : UNBOUNDED_HI;
}

function hiSub(a: number, b: number): number {
  if (!isFiniteHi(a) || !isFiniteHi(b)) return UNBOUNDED_HI;
  const d = a - b;
  return isFiniteHi(d) ? d : UNBOUNDED_HI;
}

function hiMul(a: number, b: number): number {
  if (!isFiniteHi(a) || !isFiniteHi(b)) return UNBOUNDED_HI;
  const p = a * b;
  return isFiniteHi(p) ? p : UNBOUNDED_HI;
}

function hiDivFloor(a: number, divisor: number): number {
  if (!isFiniteHi(a) || divisor <= 0) return UNBOUNDED_HI;
  return Math.floor(a / divisor);
}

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
  const i = arch.vectorRegs.indexOf(name);
  if (i >= 0) return i;
  const i256 = arch.vectorRegs256.indexOf(name);
  if (i256 >= 0 && i256 < 16) return i256;
  const i512 = arch.vectorRegs512.indexOf(name);
  if (i512 >= 0 && i512 < 16) return i512;
  return -1;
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

/**
 * The tracked value of an AArch64 `and`/`ands` with a bitmask immediate.
 *
 * A bitwise AND can only clear bits, so `x & mask <= x`: the upper bound, the upper offset
 * relation to the span parameter, and the upper polynomial all survive the mask. The mask's
 * trailing zero bits divide every result, so a mask that clears the low `k` bits
 * (`x & ~(2^k - 1)`, which the decoder reports as `-(2^k)` when the 64-bit pattern is
 * sign-extended) makes the result a multiple of `2^k`. That alignment is what lets an
 * aligned limit (`and x4, x2, #~15`) hand a 16-byte vector load its full access-width slack
 * when the loop guard compares the block offset against that limit.
 *
 * The immediate is the exact pattern the decoder decoded, or null when the pattern cannot be
 * represented without losing bits; the caller models those cases as unknown.
 */
function andMaskCatalogInt(left: IntRegVal, mask: number): IntRegVal {
  let probe = mask < 0 ? -mask : mask;
  let trailingZeros = 0;
  while (trailingZeros < 63 && probe > 0 && probe % 2 === 0) {
    probe = probe / 2;
    trailingZeros += 1;
  }
  const align = Math.pow(2, Math.min(trailingZeros, 6));
  const hi = mask >= 0 ? Math.min(left.hi, mask) : left.hi;
  return mkInt(0, hi, left.relReg, left.relMaxOff, align, null, null, left.symMax ?? left.symExact);
}

function mkInt(
  lo: number,
  hi: number,
  relReg: string | null = null,
  relMaxOff: number | null = null,
  align: number = 1,
  exactParam: string | null = null,
  symExact: Poly | null = null,
  symMax: Poly | null = null,
): IntRegVal {
  const safeHi = isFiniteHi(hi) ? hi : UNBOUNDED_HI;
  const safeLo = !isFiniteHi(safeHi) && lo >= UNBOUNDED_HI ? MAX_FINITE_LO : lo;
  const isConst = isFiniteHi(safeHi) && safeLo === safeHi;
  const a = align === 1 && isConst && safeLo >= 0 ? exactAlign(safeLo) : align;
  const ex = symExact !== null ? symExact : (isConst && safeLo >= 0 ? polyConst(safeLo) : null);
  const mx = symMax !== null ? symMax : ex;
  const d10 = safeLo >= 0 && safeHi <= MAX_TRACKED ? maxDigits10(safeHi) : null;
  return {
    tag: "int",
    lo: safeLo,
    hi: safeHi,
    relReg,
    relMaxOff,
    align: a,
    exactParam,
    symExact: ex,
    symMax: mx,
    pow2MaskOf: null,
    notPow2MaskOf: null,
    ratioId: null,
    ratio: null,
    geomShiftReg: null,
    div10Of: null,
    mul5Of: null,
    mul10Of: null,
    rem10Of: null,
    maxDigits10: d10,
    fromStackDisp: null,
  };
}

function copySymWalks(walks: readonly SymPtrWalk[]): SymPtrWalk[] {
  const out: SymPtrWalk[] = [];
  for (const w of walks) out.push({ counterReg: w.counterReg, initPoly: w.initPoly, stridePoly: w.stridePoly });
  return out;
}

function equalSymWalks(a: readonly SymPtrWalk[], b: readonly SymPtrWalk[]): boolean {
  if (a.length !== b.length) return false;
  for (const x of a) {
    let found = false;
    for (const y of b) {
      if (x.counterReg === y.counterReg && polyEqual(x.initPoly, y.initPoly) && polyEqual(x.stridePoly, y.stridePoly)) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

function commonSymWalks(a: readonly SymPtrWalk[], b: readonly SymPtrWalk[]): SymPtrWalk[] {
  const out: SymPtrWalk[] = [];
  for (const x of a) {
    for (const y of b) {
      if (x.counterReg === y.counterReg && polyEqual(x.initPoly, y.initPoly) && polyEqual(x.stridePoly, y.stridePoly)) {
        out.push({ counterReg: x.counterReg, initPoly: x.initPoly, stridePoly: x.stridePoly });
      }
    }
  }
  return out;
}

function copySymWalks2D(walks: readonly SymPtrWalk2D[]): SymPtrWalk2D[] {
  const out: SymPtrWalk2D[] = [];
  for (const w of walks) {
    out.push({
      outerReg: w.outerReg,
      innerReg: w.innerReg,
      outerStridePoly: w.outerStridePoly,
      innerStride: w.innerStride,
      initConst: w.initConst,
      awaitingInnerReset: w.awaitingInnerReset,
    });
  }
  return out;
}

function equalSymWalks2D(a: readonly SymPtrWalk2D[], b: readonly SymPtrWalk2D[]): boolean {
  if (a.length !== b.length) return false;
  for (const x of a) {
    let found = false;
    for (const y of b) {
      if (
        x.outerReg === y.outerReg &&
        x.innerReg === y.innerReg &&
        polyEqual(x.outerStridePoly, y.outerStridePoly) &&
        x.innerStride === y.innerStride &&
        x.initConst === y.initConst &&
        x.awaitingInnerReset === y.awaitingInnerReset
      ) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

function commonSymWalks2D(a: readonly SymPtrWalk2D[], b: readonly SymPtrWalk2D[]): SymPtrWalk2D[] {
  const out: SymPtrWalk2D[] = [];
  for (const x of a) {
    for (const y of b) {
      if (
        x.outerReg === y.outerReg &&
        x.innerReg === y.innerReg &&
        polyEqual(x.outerStridePoly, y.outerStridePoly) &&
        x.innerStride === y.innerStride &&
        x.initConst === y.initConst &&
        x.awaitingInnerReset === y.awaitingInnerReset
      ) {
        out.push({
          outerReg: x.outerReg,
          innerReg: x.innerReg,
          outerStridePoly: x.outerStridePoly,
          innerStride: x.innerStride,
          initConst: x.initConst,
          awaitingInnerReset: x.awaitingInnerReset,
        });
      }
    }
  }
  return out;
}

function shiftSymWalks(walks: readonly SymPtrWalk[], delta: number): SymPtrWalk[] {
  const out: SymPtrWalk[] = [];
  for (const w of walks) {
    const nextInit = polyAddConst(w.initPoly, delta);
    if (nextInit !== null) {
      out.push({ counterReg: w.counterReg, initPoly: nextInit, stridePoly: w.stridePoly });
    }
  }
  return out;
}

function shiftSymWalks2D(walks: readonly SymPtrWalk2D[], delta: number): SymPtrWalk2D[] {
  const out: SymPtrWalk2D[] = [];
  for (const w of walks) {
    if (w.awaitingInnerReset) continue;
    const nextInit = w.initConst + delta;
    if (nextInit >= -4096 && nextInit <= 4096) {
      out.push({
        outerReg: w.outerReg,
        innerReg: w.innerReg,
        outerStridePoly: w.outerStridePoly,
        innerStride: w.innerStride,
        initConst: nextInit,
        awaitingInnerReset: false,
      });
    }
  }
  return out;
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
  const offPoly = value.offPoly !== null ? polyAddConst(value.offPoly, delta) : null;
  const offMaxPoly = value.offMaxPoly !== null ? polyAddConst(value.offMaxPoly, delta) : offPoly;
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
    structType: delta === 0 ? value.structType : null,
    spanPoly: value.spanPoly,
    offPoly,
    offMaxPoly,
    symWalks: shiftSymWalks(value.symWalks, delta),
    symWalks2D: shiftSymWalks2D(value.symWalks2D, delta),
    arenaStructParam: delta === 0 ? value.arenaStructParam : null,
    arenaCursorId: delta === 0 ? value.arenaCursorId : null,
    arenaAlignMask: null,
    arenaAlignOverflowOk: false,
    baseAlign: value.baseAlign,
    offAlign: gcdAlign(value.offAlign, delta),
    absAlign: gcdAlign(value.absAlign, delta),
  };
}

function scrubArenaCursorVal(rv: CatRegVal, cursorId: number): CatRegVal {
  if (
    rv.tag === "ptr" &&
    (rv.arenaCursorId === cursorId ||
      (rv.paramReg.startsWith("$arena:") && rv.paramReg.endsWith(":" + String(cursorId))))
  ) {
    return {
      ...rv,
      paramReg: "$arena_stale",
      arenaStructParam: null,
      arenaCursorId: null,
      arenaAlignMask: null,
      arenaAlignOverflowOk: false,
    };
  }
  if (rv.tag === "arena_end" && rv.cursorId === cursorId) {
    return { tag: "other" };
  }
  return rv;
}

/** Clears stale `arenaCursorId` and `arena_end` references matching `cursorId` across regs, pushes, and spills. */
function clearArenaCursorId(state: CatState, cursorId: number): void {
  for (let i = 0; i < state.regs.length; i++) {
    const rv = state.regs[i] as CatRegVal;
    const cleaned = scrubArenaCursorVal(rv, cursorId);
    if (cleaned !== rv) state.regs[i] = cleaned;
  }
  for (let i = 0; i < state.pushed.length; i++) {
    const ps = state.pushed[i]!;
    const cleaned = scrubArenaCursorVal(ps.val, cursorId);
    if (cleaned !== ps.val) state.pushed[i] = { reg: ps.reg, val: cleaned };
  }
  for (const [disp, slot] of state.stackSlots.entries()) {
    const cleaned = scrubArenaCursorVal(slot.val, cursorId);
    if (cleaned !== slot.val) state.stackSlots.set(disp, { width: slot.width, val: cleaned });
  }
  for (let i = 0; i < state.condSlots.length; i++) {
    const cs = state.condSlots[i]!;
    const cleaned = scrubArenaCursorVal(cs.val, cursorId);
    if (cleaned !== cs.val) {
      state.condSlots[i] = { guardDisp: cs.guardDisp, targetDisp: cs.targetDisp, width: cs.width, val: cleaned };
    }
  }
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
  let symExact: Poly | null = null;
  let symMax: Poly | null = null;
  let relReg: string | null = null;
  let relMaxOff: number | null = null;
  if (value.lo >= 0 && modifier.amount >= 0 && modifier.amount <= 24) {
    let exactExtend = false;
    if (modifier.kind === "shift") {
      exactExtend = modifier.shift === "lsl";
    } else {
      const ext = modifier.extend;
      if (ext === "uxtx" || ext === "sxtx") exactExtend = true;
      else if (ext === "uxtw") exactExtend = value.hi <= 0xffffffff;
      else if (ext === "uxth") exactExtend = value.hi <= 0xffff;
      else if (ext === "uxtb") exactExtend = value.hi <= 0xff;
      else if (ext === "sxtw") exactExtend = value.hi <= 0x7fffffff;
      else if (ext === "sxth") exactExtend = value.hi <= 0x7fff;
      else if (ext === "sxtb") exactExtend = value.hi <= 0x7f;
    }
    if (exactExtend) {
      const f = Math.pow(2, modifier.amount);
      symExact = value.symExact !== null ? polyScale(value.symExact, f) : null;
      const vm = value.symMax ?? value.symExact;
      symMax = vm !== null ? polyScale(vm, f) : symExact;
      if (modifier.amount === 0) {
        relReg = value.relReg;
        relMaxOff = value.relMaxOff;
      }
    }
  }
  return mkInt(bound.lo, bound.hi, relReg, relMaxOff, bound.align, null, symExact, symMax);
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
      structType: v.structType,
      spanPoly: v.spanPoly,
      offPoly: v.offPoly,
      offMaxPoly: v.offMaxPoly,
      symWalks: copySymWalks(v.symWalks),
      symWalks2D: copySymWalks2D(v.symWalks2D),
      arenaStructParam: v.arenaStructParam,
      arenaCursorId: v.arenaCursorId,
      arenaAlignMask: v.arenaAlignMask,
      arenaAlignOverflowOk: v.arenaAlignOverflowOk,
      baseAlign: v.baseAlign,
      offAlign: v.offAlign,
      absAlign: v.absAlign,
    };
  }
  if (v.tag === "arena_end") {
    return {
      tag: "arena_end",
      cursorId: v.cursorId,
      arenaStructParam: v.arenaStructParam,
      spanParamReg: v.spanParamReg,
      spanScale: v.spanScale,
      overflowOk: v.overflowOk,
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
      symExact: v.symExact,
      symMax: v.symMax,
      pow2MaskOf: v.pow2MaskOf,
      notPow2MaskOf: v.notPow2MaskOf,
      ratioId: v.ratioId,
      ratio: v.ratio !== null ? { baseId: v.ratio.baseId, num: v.ratio.num, den: v.ratio.den } : null,
      geomShiftReg: v.geomShiftReg,
      div10Of: v.div10Of,
      mul5Of: v.mul5Of,
      mul10Of: v.mul10Of,
      rem10Of: v.rem10Of,
      maxDigits10: v.maxDigits10,
      fromStackDisp: v.fromStackDisp,
    };
  }
  if (v.tag === "saved") {
    return { tag: "saved", origReg: v.origReg };
  }
  if (v.tag === "neg64") {
    return { tag: "neg64" };
  }
  return { tag: "other" };
}

function copyXmmBound(b: XmmFloatBound | null): XmmFloatBound | null {
  if (b === null) return null;
  return { lo: b.lo, hi: b.hi, nonNan: b.nonNan, symMax: b.symMax };
}

function xmmBoundEqual(a: XmmFloatBound | null, b: XmmFloatBound | null): boolean {
  if (a === null || b === null) return a === b;
  return a.lo === b.lo && a.hi === b.hi && a.nonNan === b.nonNan && polyEqual(a.symMax, b.symMax);
}

function joinXmmBound(a: XmmFloatBound | null, b: XmmFloatBound | null): XmmFloatBound | null {
  if (a === null || b === null) return null;
  return {
    lo: Math.min(a.lo, b.lo),
    hi: Math.max(a.hi, b.hi),
    nonNan: a.nonNan && b.nonNan,
    symMax: polyEqual(a.symMax, b.symMax) ? a.symMax : null,
  };
}

function affineCapEqual(a: AffineCap, b: AffineCap): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "linear" && b.kind === "linear") {
    return (
      a.regA === b.regA &&
      a.coeffA === b.coeffA &&
      a.regB === b.regB &&
      a.coeffB === b.coeffB &&
      a.maxSum === b.maxSum
    );
  }
  if (a.kind === "linearLo" && b.kind === "linearLo") {
    return (
      a.regA === b.regA &&
      a.coeffA === b.coeffA &&
      a.regB === b.regB &&
      a.coeffB === b.coeffB &&
      a.minSum === b.minSum
    );
  }
  if (a.kind === "digits" && b.kind === "digits") {
    return (
      a.countReg === b.countReg &&
      a.valReg === b.valReg &&
      a.valId === b.valId &&
      a.maxSum === b.maxSum &&
      a.outerReg === b.outerReg &&
      a.outerCoeff === b.outerCoeff &&
      a.awaitingNonZero === b.awaitingNonZero &&
      a.valClobbered === b.valClobbered
    );
  }
  return false;
}

function joinAffineCaps(a: readonly AffineCap[], b: readonly AffineCap[], widen: boolean): AffineCap[] {
  const out: AffineCap[] = [];
  for (const ca of a) {
    for (const cb of b) {
      if (ca.kind !== cb.kind) continue;
      if (ca.kind === "linear" && cb.kind === "linear") {
        if (ca.regA === cb.regA && ca.coeffA === cb.coeffA && ca.regB === cb.regB && ca.coeffB === cb.coeffB) {
          if (!widen || cb.maxSum <= ca.maxSum) {
            out.push({
              kind: "linear",
              regA: ca.regA,
              coeffA: ca.coeffA,
              regB: ca.regB,
              coeffB: ca.coeffB,
              maxSum: Math.max(ca.maxSum, cb.maxSum),
            });
          }
        }
      } else if (ca.kind === "linearLo" && cb.kind === "linearLo") {
        if (ca.regA === cb.regA && ca.coeffA === cb.coeffA && ca.regB === cb.regB && ca.coeffB === cb.coeffB) {
          if (!widen || cb.minSum >= ca.minSum) {
            out.push({
              kind: "linearLo",
              regA: ca.regA,
              coeffA: ca.coeffA,
              regB: ca.regB,
              coeffB: ca.coeffB,
              minSum: Math.min(ca.minSum, cb.minSum),
            });
          }
        }
      } else if (ca.kind === "digits" && cb.kind === "digits") {
        if (
          ca.countReg === cb.countReg &&
          ca.valReg === cb.valReg &&
          ca.valId !== 0 &&
          ca.valId === cb.valId &&
          ca.outerReg === cb.outerReg &&
          ca.outerCoeff === cb.outerCoeff &&
          ca.awaitingNonZero === cb.awaitingNonZero &&
          ca.valClobbered === cb.valClobbered
        ) {
          if (!widen || cb.maxSum <= ca.maxSum) {
            out.push({
              kind: "digits",
              countReg: ca.countReg,
              valReg: ca.valReg,
              valId: ca.valId,
              maxSum: Math.max(ca.maxSum, cb.maxSum),
              outerReg: ca.outerReg,
              outerCoeff: ca.outerCoeff,
              awaitingNonZero: ca.awaitingNonZero,
              valClobbered: ca.valClobbered,
            });
          }
        }
      }
    }
  }
  return out;
}

function joinIneqs(a: readonly PolyIneq[], b: readonly PolyIneq[]): PolyIneq[] {
  const out: PolyIneq[] = [];
  for (const ia of a) {
    for (const ib of b) {
      if (polyEqual(ia.diff, ib.diff)) {
        out.push({ diff: ia.diff });
        break;
      }
    }
  }
  return out;
}

function copyState(s: CatState): CatState {
  const regs: CatRegVal[] = [];
  for (const r of s.regs) regs.push(copyRegVal(r));
  const pushed: SavedSlot[] = [];
  for (const slot of s.pushed) pushed.push({ reg: slot.reg, val: copyRegVal(slot.val) });
  const xmmBounds: (XmmFloatBound | null)[] = [];
  for (const xb of s.xmmBounds) xmmBounds.push(copyXmmBound(xb));
  const stackSlots = new Map<number, StackSlotVal>();
  for (const [disp, slot] of s.stackSlots.entries()) {
    stackSlots.set(disp, { width: slot.width, val: copyRegVal(slot.val) });
  }
  const condSlots: CondSlotFact[] = [];
  for (const cs of s.condSlots) {
    condSlots.push({ guardDisp: cs.guardDisp, targetDisp: cs.targetDisp, width: cs.width, val: copyRegVal(cs.val) });
  }
  const ineqs: PolyIneq[] = [];
  for (const iq of s.ineqs) ineqs.push({ diff: iq.diff });
  const affineCaps: AffineCap[] = [];
  for (const ac of s.affineCaps) affineCaps.push({ ...ac });
  return {
    regs,
    pushed,
    frameBytes: s.frameBytes,
    flags: s.flags,
    xmmDefined: s.xmmDefined.slice(),
    xmmBounds,
    paramMin: s.paramMin.slice(),
    paramEq: s.paramEq.slice(),
    stackSlots,
    condSlots,
    ineqs,
    affineCaps,
    arenaDescWritten: s.arenaDescWritten,
    entryStackResidue: s.entryStackResidue,
    regAlias: s.regAlias !== null ? { dst: s.regAlias.dst, src: s.regAlias.src } : null,
    shrByCl: s.shrByCl !== null ? { dstReg: s.shrByCl.dstReg, valReg: s.shrByCl.valReg } : null,
    highZeroScan:
      s.highZeroScan !== null
        ? {
            valReg: s.highZeroScan.valReg,
            shiftReg: s.highZeroScan.shiftReg,
            bits: s.highZeroScan.bits,
            aboveOffset: s.highZeroScan.aboveOffset,
          }
        : null,
  };
}

function highZeroScanEqual(a: HighZeroScan | null, b: HighZeroScan | null): boolean {
  if (a === null || b === null) return a === b;
  return a.valReg === b.valReg && a.shiftReg === b.shiftReg && a.bits === b.bits && a.aboveOffset === b.aboveOffset;
}

function regAliasEqual(a: RegAliasFact | null, b: RegAliasFact | null): boolean {
  if (a === null || b === null) return a === b;
  return a.dst === b.dst && a.src === b.src;
}

function shrByClEqual(a: ShrByClFact | null, b: ShrByClFact | null): boolean {
  if (a === null || b === null) return a === b;
  return a.dstReg === b.dstReg && a.valReg === b.valReg;
}

function maskBitWidth(mask: number): number {
  for (let b = 1; b <= 16; b++) {
    if (mask === (1 << b) - 1) return b;
  }
  return 0;
}

function flagsEqual(a: CatFlagFact | null, b: CatFlagFact | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.kind !== b.kind) return false;
  if (a.kind === "cmp" && b.kind === "cmp") {
    return (
      a.width === b.width &&
      a.lhsReg === b.lhsReg &&
      a.lhsSub === b.lhsSub &&
      a.rhsReg === b.rhsReg &&
      a.rhsSub === b.rhsSub &&
      a.rhsImm === b.rhsImm &&
      ((a.rhsSlotVal === null && b.rhsSlotVal === null) ||
        (a.rhsSlotVal !== null && b.rhsSlotVal !== null && regValEqual(a.rhsSlotVal, b.rhsSlotVal)))
    );
  }
  if (a.kind === "testSelf" && b.kind === "testSelf") return a.width === b.width && a.reg === b.reg && a.sub === b.sub;
  if (a.kind === "zeroFlag" && b.kind === "zeroFlag") return a.width === b.width && a.reg === b.reg && a.sub === b.sub;
  if (a.kind === "subImm" && b.kind === "subImm") {
    if (
      a.width !== b.width ||
      a.reg !== b.reg ||
      a.imm !== b.imm ||
      a.nonNegHi !== b.nonNegHi ||
      a.nonNegAlign !== b.nonNegAlign ||
      a.subFromAlignedNonNeg !== b.subFromAlignedNonNeg
    ) {
      return false;
    }
    const pa = a.pendingLinear;
    const pb = b.pendingLinear;
    if (pa === undefined || pb === undefined) return pa === pb;
    if (pa.length !== pb.length) return false;
    for (let i = 0; i < pa.length; i++) {
      const x = pa[i]!;
      const y = pb[i]!;
      if (
        x.regA !== y.regA ||
        x.coeffA !== y.coeffA ||
        x.regB !== y.regB ||
        x.coeffB !== y.coeffB ||
        x.preMaxSum !== y.preMaxSum ||
        x.target !== y.target ||
        x.coeff !== y.coeff
      ) {
        return false;
      }
    }
    return true;
  }
  if (a.kind === "testPow2" && b.kind === "testPow2") {
    return a.maskReg === b.maskReg && a.valReg === b.valReg && a.id === b.id;
  }
  if (a.kind === "testShrMask" && b.kind === "testShrMask") {
    return a.valReg === b.valReg && a.shiftReg === b.shiftReg && a.bits === b.bits;
  }
  if (a.kind === "carryAdd" && b.kind === "carryAdd") {
    return a.reg === b.reg && a.isArenaAlign === b.isArenaAlign && a.isArenaEnd === b.isArenaEnd;
  }
  if (a.kind === "cmpArenaEnd" && b.kind === "cmpArenaEnd") {
    return a.lhsReg === b.lhsReg && a.arenaStructParam === b.arenaStructParam;
  }
  if (a.kind === "ucomiss" && b.kind === "ucomiss") return a.lhsXmm === b.lhsXmm && a.rhsXmm === b.rhsXmm;
  return false;
}

function flagsMentionReg(arch: ArchDescriptor, flags: CatFlagFact | null, reg: string): boolean {
  if (flags === null) return false;
  if (flags.kind === "cmp") {
    return flags.lhsReg === reg || flags.rhsReg === reg;
  }
  if (flags.kind === "testPow2") {
    return flags.maskReg === reg || flags.valReg === reg;
  }
  if (flags.kind === "testShrMask") {
    return flags.valReg === reg || flags.shiftReg === reg;
  }
  if (flags.kind === "cmpArenaEnd") {
    return flags.lhsReg === reg || flags.arenaStructParam === reg;
  }
  if (flags.kind === "ucomiss") {
    const xIdx = xmmIdx(arch, reg);
    return xIdx >= 0 && (xIdx === flags.lhsXmm || xIdx === flags.rhsXmm);
  }
  return flags.reg === reg;
}

function invalidateFlagsOnRegWrite(arch: ArchDescriptor, state: CatState, reg: string): void {
  const flags = state.flags;
  if (flags === null) return;
  if (flagsMentionReg(arch, flags, reg)) {
    state.flags = null;
    return;
  }
  if (flags.kind === "subImm" && flags.pendingLinear !== undefined) {
    let dropped = false;
    const kept: PendingSubImmCap[] = [];
    for (let i = 0; i < flags.pendingLinear.length; i++) {
      const p = flags.pendingLinear[i]!;
      if (p.regA === reg || p.regB === reg) {
        dropped = true;
      } else {
        kept.push(p);
      }
    }
    if (dropped) {
      state.flags = { ...flags, pendingLinear: kept.length > 0 ? kept : undefined };
    }
  }
}

function clearZeroScanFactsForReg(state: CatState, norm: string): void {
  if (state.regAlias !== null && (state.regAlias.dst === norm || state.regAlias.src === norm)) {
    state.regAlias = null;
  }
  if (state.shrByCl !== null && (state.shrByCl.dstReg === norm || state.shrByCl.valReg === norm || norm === "rcx")) {
    state.shrByCl = null;
  }
  if (state.highZeroScan !== null && (state.highZeroScan.valReg === norm || state.highZeroScan.shiftReg === norm)) {
    state.highZeroScan = null;
  }
}

function ratioEqual(a: RatioBound | null, b: RatioBound | null): boolean {
  if (a === null || b === null) return a === b;
  return a.baseId === b.baseId && a.num === b.num && a.den === b.den;
}

function regValEqual(a: CatRegVal, b: CatRegVal): boolean {
  if (a.tag !== b.tag) return false;
  if (a.tag === "other" || a.tag === "neg64") return true;
  if (a.tag === "saved" && b.tag === "saved") return a.origReg === b.origReg;
  if (a.tag === "arena_end" && b.tag === "arena_end") {
    return (
      a.cursorId === b.cursorId &&
      a.arenaStructParam === b.arenaStructParam &&
      a.spanParamReg === b.spanParamReg &&
      a.spanScale === b.spanScale &&
      a.overflowOk === b.overflowOk
    );
  }
  if (a.tag === "int" && b.tag === "int") {
    return (
      a.lo === b.lo &&
      a.hi === b.hi &&
      a.relReg === b.relReg &&
      a.relMaxOff === b.relMaxOff &&
      a.align === b.align &&
      a.exactParam === b.exactParam &&
      polyEqual(a.symExact, b.symExact) &&
      polyEqual(a.symMax, b.symMax) &&
      a.pow2MaskOf === b.pow2MaskOf &&
      a.notPow2MaskOf === b.notPow2MaskOf &&
      a.ratioId === b.ratioId &&
      ratioEqual(a.ratio, b.ratio) &&
      a.geomShiftReg === b.geomShiftReg &&
      a.div10Of === b.div10Of &&
      a.mul5Of === b.mul5Of &&
      a.mul10Of === b.mul10Of &&
      a.rem10Of === b.rem10Of &&
      a.maxDigits10 === b.maxDigits10 &&
      a.fromStackDisp === b.fromStackDisp
    );
  }
  if (a.tag === "ptr" && b.tag === "ptr") {
    if (a.regions.length !== b.regions.length) return false;
    for (let i = 0; i < a.regions.length; i++) {
      if (a.regions[i] !== b.regions[i]) return false;
    }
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
      equalCatWalks(a.walks, b.walks) &&
      a.structType === b.structType &&
      polyEqual(a.spanPoly, b.spanPoly) &&
      polyEqual(a.offPoly, b.offPoly) &&
      polyEqual(a.offMaxPoly, b.offMaxPoly) &&
      equalSymWalks(a.symWalks, b.symWalks) &&
      equalSymWalks2D(a.symWalks2D, b.symWalks2D) &&
      a.arenaStructParam === b.arenaStructParam &&
      a.arenaCursorId === b.arenaCursorId &&
      a.arenaAlignMask === b.arenaAlignMask &&
      a.arenaAlignOverflowOk === b.arenaAlignOverflowOk &&
      a.baseAlign === b.baseAlign &&
      a.offAlign === b.offAlign &&
      a.absAlign === b.absAlign
    );
  }
  return false;
}

function widenUpper(hi: number, thresholds: readonly number[]): number {
  for (let i = 0; i < thresholds.length; i++) {
    const t = thresholds[i] as number;
    if (t >= hi) return t;
  }
  if (hi <= WIDEN_CAP) return WIDEN_CAP;
  if (hi <= MAX_TRACKED) return MAX_TRACKED;
  return Number.MAX_SAFE_INTEGER;
}

function joinRegVal(
  a: CatRegVal,
  b: CatRegVal,
  widen: boolean,
  thresholds: readonly number[] = [],
  varMins: ReadonlyMap<string, number> = new Map<string, number>(),
): CatRegVal {
  if (regValEqual(a, b)) return copyRegVal(a);
  if (a.tag === "int" && b.tag === "ptr" && a.lo === 0 && a.hi === 0) {
    if (widen && b.offLo !== null && b.offLo < 0) return { tag: "other" };
    return { ...copyRegVal(b) as PtrRegVal, nullable: true };
  }
  if (a.tag === "ptr" && b.tag === "int" && b.lo === 0 && b.hi === 0) {
    if (widen && a.offLo !== null && a.offLo < 0) return { tag: "other" };
    return { ...copyRegVal(a) as PtrRegVal, nullable: true };
  }
  if (a.tag === "ptr" && b.tag === "ptr" && a.paramReg === b.paramReg) {
    let offLo: number | null = null;
    let offHi: number | null = null;
    if (a.offLo !== null && b.offLo !== null) {
      if (widen && (a.offLo < 0 || b.offLo < 0)) {
        return { tag: "other" };
      }
      offLo = widen && b.offLo < a.offLo ? 0 : Math.min(a.offLo, b.offLo);
    }
    if (a.offHi !== null && b.offHi !== null) {
      if (widen && b.offHi > a.offHi) {
        const w = widenUpper(b.offHi, thresholds);
        offHi = w <= WIDEN_CAP ? w : (b.offHi <= MAX_TRACKED ? MAX_TRACKED : null);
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
    const offPoly = polyEqual(a.offPoly, b.offPoly) ? a.offPoly : null;
    let offMaxPoly: Poly | null = null;
    if (a.offMaxPoly !== null && b.offMaxPoly !== null) {
      if (polyEqual(a.offMaxPoly, b.offMaxPoly)) {
        offMaxPoly = a.offMaxPoly;
      } else if (!widen) {
        if (polyProvesLeq(a.offMaxPoly, b.offMaxPoly, varMins, [])) {
          offMaxPoly = b.offMaxPoly;
        } else if (polyProvesLeq(b.offMaxPoly, a.offMaxPoly, varMins, [])) {
          offMaxPoly = a.offMaxPoly;
        }
      } else {
        if (polyProvesLeq(b.offMaxPoly, a.offMaxPoly, varMins, [])) {
          offMaxPoly = a.offMaxPoly;
        } else if (
          b.offMaxPoly.length > a.offMaxPoly.length &&
          polyProvesLeq(a.offMaxPoly, b.offMaxPoly, varMins, [])
        ) {
          offMaxPoly = b.offMaxPoly;
        }
      }
    }
    let access: "read" | "write" | "readwrite";
    if (a.access === b.access) {
      access = a.access;
    } else if (a.access === "readwrite") {
      access = b.access;
    } else if (b.access === "readwrite") {
      access = a.access;
    } else {
      return { tag: "other" };
    }
    let regions: readonly string[] = a.regions;
    let sameRegions = a.regions.length === b.regions.length;
    if (sameRegions) {
      for (let i = 0; i < a.regions.length; i++) {
        if (a.regions[i] !== b.regions[i]) {
          sameRegions = false;
          break;
        }
      }
    }
    if (!sameRegions) {
      const commonRegions: string[] = [];
      for (const r of a.regions) {
        if (b.regions.indexOf(r) >= 0 && commonRegions.indexOf(r) < 0) commonRegions.push(r);
      }
      if (commonRegions.length === 0) {
        return { tag: "other" };
      }
      regions = commonRegions;
    }
    const fixedSpan =
      a.fixedSpan !== null && b.fixedSpan !== null ? Math.min(a.fixedSpan, b.fixedSpan) : null;
    const sameSpanParam = a.spanParamReg !== null && a.spanParamReg === b.spanParamReg;
    const spanParamReg = sameSpanParam ? a.spanParamReg : null;
    const spanScale = sameSpanParam ? Math.min(a.spanScale, b.spanScale) : 1;
    let spanPoly: Poly | null = null;
    if (a.spanPoly !== null && b.spanPoly !== null) {
      if (polyEqual(a.spanPoly, b.spanPoly)) {
        spanPoly = a.spanPoly;
      } else if (polyProvesLeq(a.spanPoly, b.spanPoly, varMins, [])) {
        spanPoly = a.spanPoly;
      } else if (polyProvesLeq(b.spanPoly, a.spanPoly, varMins, [])) {
        spanPoly = b.spanPoly;
      }
    }
    return {
      tag: "ptr",
      paramReg: a.paramReg,
      regions,
      access,
      fixedSpan,
      spanParamReg,
      spanScale,
      spanMin: Math.min(a.spanMin, b.spanMin),
      offLo,
      offHi,
      maxOffMinusSpan,
      nullable: a.nullable || b.nullable,
      walks: commonCatWalks(a.walks, b.walks),
      structType: a.structType === b.structType ? a.structType : null,
      spanPoly,
      offPoly,
      offMaxPoly,
      symWalks: commonSymWalks(a.symWalks, b.symWalks),
      symWalks2D: commonSymWalks2D(a.symWalks2D, b.symWalks2D),
      arenaStructParam: a.arenaStructParam === b.arenaStructParam ? a.arenaStructParam : null,
      arenaCursorId: a.arenaCursorId === b.arenaCursorId ? a.arenaCursorId : null,
      arenaAlignMask: a.arenaAlignMask === b.arenaAlignMask ? a.arenaAlignMask : null,
      arenaAlignOverflowOk: a.arenaAlignOverflowOk && b.arenaAlignOverflowOk,
      baseAlign: Math.min(a.baseAlign, b.baseAlign),
      offAlign: Math.min(a.offAlign, b.offAlign),
      absAlign: Math.min(a.absAlign, b.absAlign),
    };
  }
  if (a.tag === "int" && b.tag === "int") {
    let lo = Math.min(a.lo, b.lo);
    let hi = Math.max(a.hi, b.hi);
    if (widen) {
      if (b.lo < a.lo) {
        if (b.lo >= 1) lo = 1;
        else if (b.lo >= 0) lo = 0;
        else if (b.lo >= -64) lo = -64;
        else lo = -0x80000000;
      }
      if (b.hi > a.hi) {
        if (b.hi <= MAX_TRACKED) {
          hi = widenUpper(b.hi, thresholds);
        } else if (
          a.ratio !== null ||
          b.ratio !== null ||
          a.maxDigits10 !== null ||
          b.maxDigits10 !== null ||
          a.relReg !== null ||
          b.relReg !== null ||
          a.symMax !== null ||
          b.symMax !== null
        ) {
          hi = Number.MAX_SAFE_INTEGER;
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
    const symExact = polyEqual(a.symExact, b.symExact) ? a.symExact : null;
    let symMax: Poly | null = null;
    if (a.symMax !== null && b.symMax !== null) {
      if (polyEqual(a.symMax, b.symMax)) {
        symMax = a.symMax;
      } else if (!widen) {
        if (polyProvesLeq(a.symMax, b.symMax, varMins, [])) {
          symMax = b.symMax;
        } else if (polyProvesLeq(b.symMax, a.symMax, varMins, [])) {
          symMax = a.symMax;
        }
      } else {
        if (polyProvesLeq(b.symMax, a.symMax, varMins, [])) {
          symMax = a.symMax;
        } else if (polyConstValue(b.symMax) === null && polyProvesLeq(a.symMax, b.symMax, varMins, [])) {
          symMax = b.symMax;
        }
      }
    }
    const out = mkInt(lo, hi, relReg, relMaxOff, align, exactParam, symExact, symMax);
    out.pow2MaskOf = a.pow2MaskOf === b.pow2MaskOf ? a.pow2MaskOf : null;
    out.notPow2MaskOf = a.notPow2MaskOf === b.notPow2MaskOf ? a.notPow2MaskOf : null;
    out.ratioId = a.ratioId === b.ratioId ? a.ratioId : null;
    if (a.ratio !== null && b.ratio !== null && a.ratio.baseId === b.ratio.baseId) {
      if (!widen || a.ratio.num * b.ratio.den >= b.ratio.num * a.ratio.den) {
        out.ratio = a.ratio.num * b.ratio.den >= b.ratio.num * a.ratio.den
          ? { ...a.ratio }
          : { ...b.ratio };
      }
    }
    out.geomShiftReg = a.geomShiftReg === b.geomShiftReg ? a.geomShiftReg : null;
    out.div10Of = a.div10Of === b.div10Of ? a.div10Of : null;
    out.mul5Of = a.mul5Of === b.mul5Of ? a.mul5Of : null;
    out.mul10Of = a.mul10Of === b.mul10Of ? a.mul10Of : null;
    out.rem10Of = a.rem10Of === b.rem10Of ? a.rem10Of : null;
    if (a.maxDigits10 !== null && b.maxDigits10 !== null) {
      if (!widen || b.maxDigits10 <= a.maxDigits10) {
        out.maxDigits10 = Math.max(a.maxDigits10, b.maxDigits10);
      } else {
        out.maxDigits10 = 20;
      }
    } else {
      out.maxDigits10 = null;
    }
    out.fromStackDisp = a.fromStackDisp === b.fromStackDisp ? a.fromStackDisp : null;
    return out;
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
    const align = val.align === 1 && lo === hi && lo >= 0 ? exactAlign(lo) : val.align;
    // If `val.hi <= paramMin[p]`, then `val <= param(p) + (hi - paramMin[p])`.
    if (relReg === null && lo >= 0) {
      for (const pIdx of lengthParamIndices) {
        const pMin = next.paramMin[pIdx] as number;
        if (hi <= pMin) {
          relReg = arch.gpr64[pIdx] as string;
          relMaxOff = hi - pMin;
          break;
        }
      }
    } else if (relReg !== null && relMaxOff !== null) {
      const pIdx = gprIdx(arch, relReg);
      if (pIdx >= 0) {
        const pMin = next.paramMin[pIdx] as number;
        if (hi <= pMin && hi - pMin < relMaxOff) {
          relMaxOff = hi - pMin;
        }
        const pMax = paramMax[pIdx] as number;
        const relCap = hiAdd(pMax, relMaxOff);
        if (relCap < hi) {
          hi = relCap;
        }
      }
    }
    if (align > 1 && lo >= 0 && hi <= MAX_TRACKED) {
      lo = Math.ceil(lo / align) * align;
      hi = Math.floor(hi / align) * align;
    }
    const capHi = affineCapUpper(arch, next, arch.gpr64[i] as string);
    if (capHi !== null && capHi < hi) {
      hi = capHi;
    }
    const capLo = affineCapLower(arch, next, arch.gpr64[i] as string);
    if (capLo !== null && capLo > lo && capLo <= hi) {
      lo = capLo;
    }
    if (lo > hi) {
      next.regs[i] = { tag: "other" };
    } else {
      const rebuilt = mkInt(lo, hi, relReg, relMaxOff, align, val.exactParam, val.symExact, val.symMax);
      rebuilt.pow2MaskOf = val.pow2MaskOf;
      rebuilt.notPow2MaskOf = val.notPow2MaskOf;
      rebuilt.ratioId = val.ratioId;
      rebuilt.ratio = val.ratio;
      rebuilt.geomShiftReg = val.geomShiftReg;
      rebuilt.div10Of = val.div10Of;
      rebuilt.mul5Of = val.mul5Of;
      rebuilt.mul10Of = val.mul10Of;
      rebuilt.rem10Of = val.rem10Of;
      if (val.maxDigits10 !== null && (rebuilt.maxDigits10 === null || val.maxDigits10 < rebuilt.maxDigits10)) {
        rebuilt.maxDigits10 = val.maxDigits10;
      }
      rebuilt.fromStackDisp = val.fromStackDisp;
      next.regs[i] = rebuilt;
    }
  }
  return next;
}

function joinStates(
  arch: ArchDescriptor,
  a: CatState,
  b: CatState,
  widen: boolean,
  thresholds: readonly number[] = [],
  contractParamMin: readonly number[] = [],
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
  const sharedVarMins = new Map<string, number>();
  for (let i = 0; i < 16 && i < arch.gpr64.length; i++) {
    const mn = Math.min(a.paramMin[i] as number, b.paramMin[i] as number);
    if (mn > 0) sharedVarMins.set(arch.gpr64[i] as string, mn);
  }
  // Also include runtime-loaded positive variables (e.g. L40, L43 in denoise_atrous) whose
  // stack slots prove lo >= 1 on both sides!
  for (const [disp, sa] of a.stackSlots.entries()) {
    const sb = b.stackSlots.get(disp);
    if (
      sb !== undefined &&
      sa.val.tag === "int" &&
      sb.val.tag === "int" &&
      sa.val.symExact !== null &&
      polyEqual(sa.val.symExact, sb.val.symExact) &&
      sa.val.symExact.length === 1 &&
      sa.val.symExact[0]!.coeff === 1 &&
      sa.val.symExact[0]!.vars.length === 1
    ) {
      const mn = Math.min(sa.val.lo, sb.val.lo);
      if (mn > 0) sharedVarMins.set(sa.val.symExact[0]!.vars[0] as string, mn);
    }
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
    const jv = joinRegVal(sa.val, sb.val, widen, thresholds, sharedVarMins);
    if (!regValEqual(sa.val, jv)) changed = true;
    pushed.push({ reg: sa.reg, val: jv });
  }
  // Before joining registers, if one side of a join is a loop-entry edge with an exact offset
  // that satisfies a pointer walk invariant carried on the other side, attach that walk on local
  // copies (never mutating input states `a` or `b` in place!) so `commonCatWalks` / `commonSymWalks`
  // / `commonSymWalks2D` keeps the proven invariant without hiding join changes.
  const regs: CatRegVal[] = [];
  for (let i = 0; i < a.regs.length; i++) {
    const origA = a.regs[i] as CatRegVal;
    const origB = b.regs[i] as CatRegVal;
    let ra = origA;
    let rb = origB;
    if (origA.tag === "ptr" && origB.tag === "ptr" && origA.paramReg === origB.paramReg) {
      const augmentPtr = (entryState: CatState, entryPtr: PtrRegVal, loopPtr: PtrRegVal): PtrRegVal => {
        let out: PtrRegVal | null = null;
        const ensureCopy = (): PtrRegVal => {
          if (out === null) out = copyRegVal(entryPtr) as PtrRegVal;
          return out;
        };
        if (
          entryPtr.fixedSpan !== null &&
          entryPtr.fixedSpan === loopPtr.fixedSpan &&
          entryPtr.offLo !== null &&
          entryPtr.offLo === entryPtr.offHi &&
          loopPtr.walks.length > 0
        ) {
          for (const w of loopPtr.walks) {
            const cIdx = gprIdx(arch, w.reg);
            const cv = cIdx >= 0 ? (entryState.regs[cIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (cv.tag === "int" && cv.lo === cv.hi && entryPtr.offLo + cv.lo * w.scale === entryPtr.fixedSpan + w.sum) {
              const target = ensureCopy();
              let dup = false;
              for (const ex of target.walks) {
                if (ex.reg === w.reg && ex.scale === w.scale && ex.sum === w.sum) { dup = true; break; }
              }
              if (!dup) target.walks.push({ reg: w.reg, scale: w.scale, sum: w.sum });
            }
          }
        }
        if (entryPtr.offPoly !== null && loopPtr.symWalks.length > 0) {
          for (const sw of loopPtr.symWalks) {
            const cIdx = gprIdx(arch, sw.counterReg);
            const cv = cIdx >= 0 ? (entryState.regs[cIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (cv.tag === "int" && cv.lo === cv.hi && cv.lo >= 0) {
              const step = polyScale(sw.stridePoly, cv.lo);
              const expected = step !== null ? polyAdd(sw.initPoly, step) : null;
              if (expected !== null && polyEqual(entryPtr.offPoly, expected)) {
                const target = ensureCopy();
                let dup = false;
                for (const ex of target.symWalks) {
                  if (ex.counterReg === sw.counterReg && polyEqual(ex.initPoly, sw.initPoly) && polyEqual(ex.stridePoly, sw.stridePoly)) { dup = true; break; }
                }
                if (!dup) target.symWalks.push(sw);
              }
            }
          }
        }
        if (entryPtr.offPoly !== null && loopPtr.symWalks2D.length > 0) {
          for (const sw2 of loopPtr.symWalks2D) {
            const oIdx = gprIdx(arch, sw2.outerReg);
            const iIdx = gprIdx(arch, sw2.innerReg);
            const ov = oIdx >= 0 ? (entryState.regs[oIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            const iv = iIdx >= 0 ? (entryState.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            const outerZero = ov.tag === "int" && ov.lo === 0 && ov.hi === 0;
            const innerExact = iv.tag === "int" && iv.lo === iv.hi && iv.lo >= 0 ? iv.lo : null;
            const offVal = polyConstValue(entryPtr.offPoly);
            const matches =
              offVal !== null &&
              outerZero &&
              ((sw2.awaitingInnerReset && offVal === sw2.initConst) ||
                (!sw2.awaitingInnerReset && innerExact !== null && offVal === sw2.initConst + innerExact * sw2.innerStride));
            if (matches) {
              const target = ensureCopy();
              let dup = false;
              for (const ex of target.symWalks2D) {
                if (ex.outerReg === sw2.outerReg && ex.innerReg === sw2.innerReg && polyEqual(ex.outerStridePoly, sw2.outerStridePoly) && ex.innerStride === sw2.innerStride && ex.initConst === sw2.initConst && ex.awaitingInnerReset === sw2.awaitingInnerReset) { dup = true; break; }
              }
              if (!dup) target.symWalks2D.push(sw2);
            }
          }
        }
        return out ?? entryPtr;
      };
      ra = augmentPtr(a, origA, origB);
      rb = augmentPtr(b, origB, origA);
    }
    const jr = joinRegVal(ra, rb, widen, thresholds, sharedVarMins);
    if (!regValEqual(origA, jr)) changed = true;
    regs.push(jr);
  }
  const xmmDefined: boolean[] = [];
  const xmmBounds: (XmmFloatBound | null)[] = [];
  for (let i = 0; i < a.xmmDefined.length; i++) {
    const nextDef = (a.xmmDefined[i] as boolean) && (b.xmmDefined[i] as boolean);
    if (nextDef !== a.xmmDefined[i]) changed = true;
    xmmDefined.push(nextDef);
    const jb = joinXmmBound(a.xmmBounds[i] ?? null, b.xmmBounds[i] ?? null);
    if (!xmmBoundEqual(a.xmmBounds[i] ?? null, jb)) changed = true;
    xmmBounds.push(jb);
  }
  const paramMin: number[] = [];
  for (let i = 0; i < a.paramMin.length; i++) {
    const ma = a.paramMin[i] as number;
    const mb = b.paramMin[i] as number;
    const floorMin = contractParamMin[i] ?? 0;
    const mn = widen && mb < ma ? floorMin : Math.max(floorMin, Math.min(ma, mb));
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
  // Join local stack slots (retain slots present on both sides with same width).
  const stackSlots = new Map<number, StackSlotVal>();
  for (const [disp, sa] of a.stackSlots.entries()) {
    const sb = b.stackSlots.get(disp);
    if (sb !== undefined && sa.width === sb.width) {
      const jv = joinRegVal(sa.val, sb.val, widen, thresholds);
      if (!regValEqual(sa.val, jv)) changed = true;
      stackSlots.set(disp, { width: sa.width, val: jv });
    } else {
      changed = true;
    }
  }
  // Join guarded conditional stack slot facts (`slot[guardDisp] != 0 => slot[targetDisp] holds val`).
  // If one side guarantees the full 4-byte guard `slot[guardDisp] == 0`, the implication holds vacuously on that side!
  const guardZeroOn = (st: CatState, guardDisp: number): boolean => {
    const g = st.stackSlots.get(guardDisp);
    return g !== undefined && g.width === 4 && g.val.tag === "int" && g.val.lo === 0 && g.val.hi === 0;
  };
  const condSlots: CondSlotFact[] = [];
  const allCondCandidates: CondSlotFact[] = [];
  for (const cs of a.condSlots) allCondCandidates.push(cs);
  for (const cs of b.condSlots) {
    let seen = false;
    for (const ex of allCondCandidates) {
      if (ex.guardDisp === cs.guardDisp && ex.targetDisp === cs.targetDisp && ex.width === cs.width) {
        seen = true;
        break;
      }
    }
    if (!seen) allCondCandidates.push(cs);
  }
  for (const cand of allCondCandidates) {
    const findIn = (st: CatState): CatRegVal | "vacuous" | null => {
      if (guardZeroOn(st, cand.guardDisp)) return "vacuous";
      for (const cs of st.condSlots) {
        if (cs.guardDisp === cand.guardDisp && cs.targetDisp === cand.targetDisp && cs.width === cand.width) {
          return cs.val;
        }
      }
      const direct = st.stackSlots.get(cand.targetDisp);
      if (direct !== undefined && direct.width === cand.width) return direct.val;
      return null;
    };
    const va = findIn(a);
    const vb = findIn(b);
    if (va === null || vb === null) continue;
    if (va === "vacuous" && vb === "vacuous") continue;
    const merged =
      va === "vacuous"
        ? copyRegVal(vb as CatRegVal)
        : vb === "vacuous"
          ? copyRegVal(va)
          : joinRegVal(va, vb, widen, thresholds);
    condSlots.push({ guardDisp: cand.guardDisp, targetDisp: cand.targetDisp, width: cand.width, val: merged });
  }
  if (condSlots.length !== a.condSlots.length) {
    changed = true;
  } else {
    for (let i = 0; i < condSlots.length; i++) {
      const ca = a.condSlots[i]!;
      const cb = condSlots[i]!;
      if (ca.guardDisp !== cb.guardDisp || ca.targetDisp !== cb.targetDisp || ca.width !== cb.width || !regValEqual(ca.val, cb.val)) {
        changed = true;
        break;
      }
    }
  }
  const ineqs = joinIneqs(a.ineqs, b.ineqs);
  if (ineqs.length !== a.ineqs.length) changed = true;
  const affineCaps = joinAffineCaps(a.affineCaps, b.affineCaps, widen);
  if (affineCaps.length !== a.affineCaps.length) {
    changed = true;
  } else {
    for (let i = 0; i < affineCaps.length; i++) {
      if (!affineCapEqual(a.affineCaps[i]!, affineCaps[i]!)) {
        changed = true;
        break;
      }
    }
  }
  const nextFlags = flagsEqual(a.flags, b.flags) ? a.flags : null;
  if (!flagsEqual(a.flags, nextFlags)) changed = true;
  const arenaDescWritten = a.arenaDescWritten || b.arenaDescWritten;
  if (arenaDescWritten !== a.arenaDescWritten) changed = true;
  const regAlias = regAliasEqual(a.regAlias, b.regAlias) ? a.regAlias : null;
  if (!regAliasEqual(a.regAlias, regAlias)) changed = true;
  const shrByCl = shrByClEqual(a.shrByCl, b.shrByCl) ? a.shrByCl : null;
  if (!shrByClEqual(a.shrByCl, shrByCl)) changed = true;
  let highZeroScan: HighZeroScan | null = null;
  if (highZeroScanEqual(a.highZeroScan, b.highZeroScan)) {
    highZeroScan = a.highZeroScan;
  } else if (a.highZeroScan === null && b.highZeroScan !== null && b.highZeroScan.aboveOffset === b.highZeroScan.bits) {
    // Entry path vacuously satisfies `bits >= shiftReg + bits (= 64)` when `shiftReg == 64 - bits`.
    const sIdx = gprIdx(arch, b.highZeroScan.shiftReg);
    const aShift = sIdx >= 0 ? (a.regs[sIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    if (aShift.tag === "int" && aShift.lo === 64 - b.highZeroScan.bits && aShift.hi === 64 - b.highZeroScan.bits) {
      highZeroScan = b.highZeroScan;
    }
  } else if (b.highZeroScan === null && a.highZeroScan !== null && a.highZeroScan.aboveOffset === a.highZeroScan.bits) {
    const sIdx = gprIdx(arch, a.highZeroScan.shiftReg);
    const bShift = sIdx >= 0 ? (b.regs[sIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    if (bShift.tag === "int" && bShift.lo === 64 - a.highZeroScan.bits && bShift.hi === 64 - a.highZeroScan.bits) {
      highZeroScan = a.highZeroScan;
    }
  }
  if (!highZeroScanEqual(a.highZeroScan, highZeroScan)) changed = true;
  return {
    ok: true,
    state: {
      regs,
      pushed,
      frameBytes: a.frameBytes,
      flags: nextFlags,
      xmmDefined,
      xmmBounds,
      paramMin,
      paramEq,
      stackSlots,
      condSlots,
      ineqs,
      affineCaps,
      arenaDescWritten,
      entryStackResidue:
        a.entryStackResidue === b.entryStackResidue ? a.entryStackResidue : "mod8_any",
      regAlias,
      shrByCl,
      highZeroScan,
    },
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
  const evalConst = (e: SpanExpr): number | null => {
    if (e.op === "const") return e.value;
    if (e.op === "param") return null;
    if (e.op === "div_const") {
      if (e.divisor < 1) return null;
      const a = evalConst(e.a);
      return a !== null ? Math.floor(a / e.divisor) : null;
    }
    if (e.op === "shr_const") {
      if (e.shift < 0 || e.shift > 52) return null;
      const a = evalConst(e.a);
      return a !== null ? Math.floor(a / Math.pow(2, e.shift)) : null;
    }
    if (e.op === "align_up") {
      if (e.align < 1 || (e.align & (e.align - 1)) !== 0) return null;
      const a = evalConst(e.a);
      if (a === null) return null;
      const shifted = a + (e.align - 1);
      if (!Number.isSafeInteger(shifted)) return null;
      const res = Math.floor(shifted / e.align) * e.align;
      return Number.isSafeInteger(res) && res <= MAX_TRACKED ? res : null;
    }
    const a = evalConst(e.a);
    const b = evalConst(e.b);
    if (a === null || b === null) return null;
    if (e.op === "add") return a + b <= MAX_TRACKED ? a + b : null;
    if (e.op === "sub") return a >= b ? a - b : null;
    if (e.op === "mul") return a * b <= MAX_TRACKED ? a * b : null;
    if (e.op === "min") return Math.min(a, b);
    if (e.op === "max") return Math.max(a, b);
    return null;
  };
  const folded = evalConst(expr);
  if (folded !== null) {
    return { fixedSpan: folded, spanParamReg: null, spanScale: 1, spanMin: folded };
  }
  const evalMin = (e: SpanExpr): number => {
    if (e.op === "const") return e.value;
    if (e.op === "param") return paramMins.get(e.reg) ?? 0;
    if (e.op === "add") {
      const s = evalMin(e.a) + evalMin(e.b);
      return Number.isSafeInteger(s) ? Math.min(s, MAX_TRACKED) : 0;
    }
    if (e.op === "mul") {
      const p = evalMin(e.a) * evalMin(e.b);
      return Number.isSafeInteger(p) ? Math.min(p, MAX_TRACKED) : 0;
    }
    if (e.op === "div_const") {
      return e.divisor >= 1 ? Math.floor(evalMin(e.a) / e.divisor) : 0;
    }
    if (e.op === "shr_const") {
      return e.shift >= 0 && e.shift <= 52 ? Math.floor(evalMin(e.a) / Math.pow(2, e.shift)) : 0;
    }
    if (e.op === "min") {
      return Math.min(evalMin(e.a), evalMin(e.b));
    }
    if (e.op === "max") {
      return Math.max(evalMin(e.a), evalMin(e.b));
    }
    if (e.op === "align_up") {
      if (e.align < 1 || (e.align & (e.align - 1)) !== 0) return 0;
      const a = evalMin(e.a);
      const shifted = a + (e.align - 1);
      if (!Number.isSafeInteger(shifted)) return 0;
      const r = Math.floor(shifted / e.align) * e.align;
      return Number.isSafeInteger(r) ? Math.min(r, MAX_TRACKED) : 0;
    }
    return 0;
  };
  return { fixedSpan: null, spanParamReg: null, spanScale: 1, spanMin: evalMin(expr) };
}

function profileForContract(contract: RoutineContract): LeafProfile {
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  return profileByIdForArch(arch, contract.isa_profile) ?? defaultProfileForArch(arch);
}

function isWideU64Param(width: number, max: RoutineContract["abi"]["params"][number] extends never ? never : number | string): boolean {
  if (width !== 64) return false;
  if (max === "profile.max_u64") return true;
  return typeof max === "number" && max > MAX_TRACKED;
}

function hasLocalSymbol(p: Poly): boolean {
  for (let i = 0; i < p.length; i++) {
    const vars = p[i]!.vars;
    for (let j = 0; j < vars.length; j++) {
      const v = vars[j] as string;
      if (v.startsWith("L") || v.startsWith("bf_") || v.startsWith("R_")) return true;
    }
  }
  return false;
}

function polyMatchesSym(p: Poly | null, target: string, isPrefix: boolean): boolean {
  if (p === null) return false;
  for (let i = 0; i < p.length; i++) {
    const vars = p[i]!.vars;
    for (let j = 0; j < vars.length; j++) {
      const v = vars[j] as string;
      if (isPrefix ? v.startsWith(target) : v === target) return true;
    }
  }
  return false;
}

function scrubRegValSym(rv: CatRegVal, target: string, isPrefix: boolean): CatRegVal {
  if (rv.tag === "int") {
    const dropEx = polyMatchesSym(rv.symExact, target, isPrefix);
    const dropMax = polyMatchesSym(rv.symMax, target, isPrefix);
    if (!dropEx && !dropMax) return rv;
    const copy = copyRegVal(rv) as IntRegVal;
    if (dropEx) copy.symExact = null;
    if (dropMax) copy.symMax = null;
    return copy;
  }
  if (rv.tag === "ptr") {
    const dropSpan = polyMatchesSym(rv.spanPoly, target, isPrefix);
    const dropOff = polyMatchesSym(rv.offPoly, target, isPrefix);
    const dropOffMax = polyMatchesSym(rv.offMaxPoly, target, isPrefix);
    let dropWalk = false;
    for (let i = 0; i < rv.symWalks.length; i++) {
      const sw = rv.symWalks[i]!;
      if (polyMatchesSym(sw.initPoly, target, isPrefix) || polyMatchesSym(sw.stridePoly, target, isPrefix)) {
        dropWalk = true;
        break;
      }
    }
    let dropWalk2D = false;
    for (let i = 0; i < rv.symWalks2D.length; i++) {
      const sw = rv.symWalks2D[i]!;
      if (polyMatchesSym(sw.outerStridePoly, target, isPrefix)) {
        dropWalk2D = true;
        break;
      }
    }
    if (!dropSpan && !dropOff && !dropOffMax && !dropWalk && !dropWalk2D) return rv;
    const copy = copyRegVal(rv) as PtrRegVal;
    if (dropSpan) copy.spanPoly = null;
    if (dropOff) copy.offPoly = null;
    if (dropOffMax) copy.offMaxPoly = null;
    if (dropWalk) {
      const kept: SymPtrWalk[] = [];
      for (let i = 0; i < copy.symWalks.length; i++) {
        const sw = copy.symWalks[i]!;
        if (!polyMatchesSym(sw.initPoly, target, isPrefix) && !polyMatchesSym(sw.stridePoly, target, isPrefix)) {
          kept.push(sw);
        }
      }
      copy.symWalks = kept;
    }
    if (dropWalk2D) {
      const kept2D: SymPtrWalk2D[] = [];
      for (let i = 0; i < copy.symWalks2D.length; i++) {
        const sw = copy.symWalks2D[i]!;
        if (!polyMatchesSym(sw.outerStridePoly, target, isPrefix)) {
          kept2D.push(sw);
        }
      }
      copy.symWalks2D = kept2D;
    }
    return copy;
  }
  return rv;
}

function scrubRatioIdVal(rv: CatRegVal, id: number): CatRegVal {
  if (rv.tag !== "int") return rv;
  const dropDiv = rv.div10Of === id;
  const dropRatio = rv.ratio !== null && rv.ratio.baseId === id;
  const dropMul5 = rv.mul5Of === id;
  const dropMul10 = rv.mul10Of === id;
  const dropRem10 = rv.rem10Of === id;
  if (!dropDiv && !dropRatio && !dropMul5 && !dropMul10 && !dropRem10) return rv;
  const copy = copyRegVal(rv) as IntRegVal;
  if (dropDiv) copy.div10Of = null;
  if (dropRatio) {
    copy.ratio = null;
    copy.geomShiftReg = null;
  }
  if (dropMul5) copy.mul5Of = null;
  if (dropMul10) copy.mul10Of = null;
  if (dropRem10) copy.rem10Of = null;
  return copy;
}

/** Clears stale `div10Of`/`ratio`/`mul5Of`/`mul10Of`/`rem10Of` tags referencing `id` across all state stores. */
function clearRatioIdRefs(state: CatState, id: number): void {
  for (let i = 0; i < state.regs.length; i++) {
    const rv = state.regs[i] as CatRegVal;
    const cleaned = scrubRatioIdVal(rv, id);
    if (cleaned !== rv) state.regs[i] = cleaned;
  }
  for (let i = 0; i < state.pushed.length; i++) {
    const ps = state.pushed[i]!;
    const cleaned = scrubRatioIdVal(ps.val, id);
    if (cleaned !== ps.val) state.pushed[i] = { reg: ps.reg, val: cleaned };
  }
  for (const [disp, slot] of state.stackSlots.entries()) {
    const cleaned = scrubRatioIdVal(slot.val, id);
    if (cleaned !== slot.val) state.stackSlots.set(disp, { width: slot.width, val: cleaned });
  }
  for (let i = 0; i < state.condSlots.length; i++) {
    const cs = state.condSlots[i]!;
    const cleaned = scrubRatioIdVal(cs.val, id);
    if (cleaned !== cs.val) {
      state.condSlots[i] = { guardDisp: cs.guardDisp, targetDisp: cs.targetDisp, width: cs.width, val: cleaned };
    }
  }
  if (state.flags !== null && state.flags.kind === "cmp" && state.flags.rhsSlotVal !== null) {
    const cleaned = scrubRatioIdVal(state.flags.rhsSlotVal, id);
    if (cleaned !== state.flags.rhsSlotVal && cleaned.tag === "int") {
      state.flags = { ...state.flags, rhsSlotVal: cleaned };
    }
  }
}

/** Clears or advances `geomShiftReg` references to `reg` across all stores. */
function clearGeomShiftReg(state: CatState, reg: string, promotePending: boolean): void {
  const pendTag = "PENDING:" + reg;
  const shrTag = "SHR:" + reg;
  const scrub = (rv: CatRegVal): CatRegVal => {
    if (rv.tag !== "int" || rv.geomShiftReg === null) return rv;
    if (promotePending) {
      if (rv.geomShiftReg === pendTag) {
        const copy = copyRegVal(rv) as IntRegVal;
        copy.geomShiftReg = reg;
        return copy;
      }
      if (rv.geomShiftReg === reg || rv.geomShiftReg === shrTag) {
        const copy = copyRegVal(rv) as IntRegVal;
        copy.geomShiftReg = null;
        return copy;
      }
      return rv;
    }
    if (rv.geomShiftReg === reg || rv.geomShiftReg === pendTag || rv.geomShiftReg === shrTag) {
      const copy = copyRegVal(rv) as IntRegVal;
      copy.geomShiftReg = null;
      return copy;
    }
    return rv;
  };
  for (let i = 0; i < state.regs.length; i++) {
    const rv = state.regs[i] as CatRegVal;
    const cleaned = scrub(rv);
    if (cleaned !== rv) state.regs[i] = cleaned;
  }
  for (let i = 0; i < state.pushed.length; i++) {
    const ps = state.pushed[i]!;
    const cleaned = scrub(ps.val);
    if (cleaned !== ps.val) state.pushed[i] = { reg: ps.reg, val: cleaned };
  }
  for (const [disp, slot] of state.stackSlots.entries()) {
    const cleaned = scrub(slot.val);
    if (cleaned !== slot.val) state.stackSlots.set(disp, { width: slot.width, val: cleaned });
  }
  for (let i = 0; i < state.condSlots.length; i++) {
    const cs = state.condSlots[i]!;
    const cleaned = scrub(cs.val);
    if (cleaned !== cs.val) {
      state.condSlots[i] = { guardDisp: cs.guardDisp, targetDisp: cs.targetDisp, width: cs.width, val: cleaned };
    }
  }
  if (state.flags !== null && state.flags.kind === "cmp" && state.flags.rhsSlotVal !== null) {
    const cleaned = scrub(state.flags.rhsSlotVal);
    if (cleaned !== state.flags.rhsSlotVal && cleaned.tag === "int") {
      state.flags = { ...state.flags, rhsSlotVal: cleaned };
    }
  }
}

/** Drops walking-pointer invariants referencing any register in `writtenRegs` from a single `CatRegVal`. */
function dropPtrWalksForRegs(rv: CatRegVal, writtenRegs: readonly string[]): CatRegVal {
  if (rv.tag !== "ptr") return rv;
  if (rv.walks.length === 0 && rv.symWalks.length === 0 && rv.symWalks2D.length === 0) return rv;
  let dropped = false;
  const keptWalks: CatWalk[] = [];
  for (const w of rv.walks) {
    if (writtenRegs.indexOf(w.reg) >= 0) dropped = true;
    else keptWalks.push(w);
  }
  const keptSymWalks: SymPtrWalk[] = [];
  for (const sw of rv.symWalks) {
    if (writtenRegs.indexOf(sw.counterReg) >= 0) dropped = true;
    else keptSymWalks.push(sw);
  }
  const keptSymWalks2D: SymPtrWalk2D[] = [];
  for (const sw2 of rv.symWalks2D) {
    if (writtenRegs.indexOf(sw2.outerReg) >= 0 || writtenRegs.indexOf(sw2.innerReg) >= 0) dropped = true;
    else keptSymWalks2D.push(sw2);
  }
  if (!dropped) return rv;
  return {
    ...rv,
    walks: keptWalks,
    symWalks: keptSymWalks,
    symWalks2D: keptSymWalks2D,
  };
}

/** Drops stale walking-pointer bounds from non-register pointer stores (stackSlots, pushed, condSlots). */
function dropNonRegPtrWalks(state: CatState, writtenRegs: readonly string[]): void {
  if (writtenRegs.length === 0) return;
  for (let i = 0; i < state.pushed.length; i++) {
    const ps = state.pushed[i]!;
    const cleaned = dropPtrWalksForRegs(ps.val, writtenRegs);
    if (cleaned !== ps.val) state.pushed[i] = { reg: ps.reg, val: cleaned };
  }
  for (const [disp, slot] of state.stackSlots.entries()) {
    const cleaned = dropPtrWalksForRegs(slot.val, writtenRegs);
    if (cleaned !== slot.val) state.stackSlots.set(disp, { width: slot.width, val: cleaned });
  }
  for (let i = 0; i < state.condSlots.length; i++) {
    const cs = state.condSlots[i]!;
    const cleaned = dropPtrWalksForRegs(cs.val, writtenRegs);
    if (cleaned !== cs.val) {
      state.condSlots[i] = { guardDisp: cs.guardDisp, targetDisp: cs.targetDisp, width: cs.width, val: cleaned };
    }
  }
}

/** Consumes all `div10` quotient/product/remainder facts (`div10Of`/`mul5Of`/`mul10Of`/`rem10Of === divId`) across all stores. */
function consumeRem10State(state: CatState, divId: number): void {
  const scrub = (rv: CatRegVal): CatRegVal => {
    if (
      rv.tag === "int" &&
      (rv.div10Of === divId || rv.mul5Of === divId || rv.mul10Of === divId || rv.rem10Of === divId)
    ) {
      const copy = copyRegVal(rv) as IntRegVal;
      if (copy.div10Of === divId) copy.div10Of = null;
      if (copy.mul5Of === divId) copy.mul5Of = null;
      if (copy.mul10Of === divId) copy.mul10Of = null;
      if (copy.rem10Of === divId) copy.rem10Of = null;
      return copy;
    }
    return rv;
  };
  for (let i = 0; i < state.regs.length; i++) {
    const rv = state.regs[i] as CatRegVal;
    const cleaned = scrub(rv);
    if (cleaned !== rv) state.regs[i] = cleaned;
  }
  for (let i = 0; i < state.pushed.length; i++) {
    const ps = state.pushed[i]!;
    const cleaned = scrub(ps.val);
    if (cleaned !== ps.val) state.pushed[i] = { reg: ps.reg, val: cleaned };
  }
  for (const [disp, slot] of state.stackSlots.entries()) {
    const cleaned = scrub(slot.val);
    if (cleaned !== slot.val) state.stackSlots.set(disp, { width: slot.width, val: cleaned });
  }
  for (let i = 0; i < state.condSlots.length; i++) {
    const cs = state.condSlots[i]!;
    const cleaned = scrub(cs.val);
    if (cleaned !== cs.val) {
      state.condSlots[i] = { guardDisp: cs.guardDisp, targetDisp: cs.targetDisp, width: cs.width, val: cleaned };
    }
  }
  if (state.flags !== null && state.flags.kind === "cmp" && state.flags.rhsSlotVal !== null) {
    const cleaned = scrub(state.flags.rhsSlotVal);
    if (cleaned !== state.flags.rhsSlotVal && cleaned.tag === "int") {
      state.flags = { ...state.flags, rhsSlotVal: cleaned };
    }
  }
}

/** Clears unchecked `pow2MaskOf === "cand:" + reg` across all stores when `reg` is modified. */
function clearCandPow2(state: CatState, reg: string): void {
  const cand = "cand:" + reg;
  const scrub = (rv: CatRegVal): CatRegVal => {
    if (rv.tag === "int" && rv.pow2MaskOf === cand) {
      const copy = copyRegVal(rv) as IntRegVal;
      copy.pow2MaskOf = null;
      return copy;
    }
    return rv;
  };
  for (let i = 0; i < state.regs.length; i++) {
    const rv = state.regs[i] as CatRegVal;
    const cleaned = scrub(rv);
    if (cleaned !== rv) state.regs[i] = cleaned;
  }
  for (let i = 0; i < state.pushed.length; i++) {
    const ps = state.pushed[i]!;
    const cleaned = scrub(ps.val);
    if (cleaned !== ps.val) state.pushed[i] = { reg: ps.reg, val: cleaned };
  }
  for (const [disp, slot] of state.stackSlots.entries()) {
    const cleaned = scrub(slot.val);
    if (cleaned !== slot.val) state.stackSlots.set(disp, { width: slot.width, val: cleaned });
  }
  for (let i = 0; i < state.condSlots.length; i++) {
    const cs = state.condSlots[i]!;
    const cleaned = scrub(cs.val);
    if (cleaned !== cs.val) {
      state.condSlots[i] = { guardDisp: cs.guardDisp, targetDisp: cs.targetDisp, width: cs.width, val: cleaned };
    }
  }
  if (state.flags !== null && state.flags.kind === "cmp" && state.flags.rhsSlotVal !== null) {
    const cleaned = scrub(state.flags.rhsSlotVal);
    if (cleaned !== state.flags.rhsSlotVal && cleaned.tag === "int") {
      state.flags = { ...state.flags, rhsSlotVal: cleaned };
    }
  }
}

function purgeSymVars(state: CatState, target: string, isPrefix: boolean): void {
  for (let i = 0; i < state.regs.length; i++) {
    const rv = state.regs[i] as CatRegVal;
    const cleaned = scrubRegValSym(rv, target, isPrefix);
    if (cleaned !== rv) state.regs[i] = cleaned;
  }
  for (let i = 0; i < state.pushed.length; i++) {
    const ps = state.pushed[i]!;
    const cleaned = scrubRegValSym(ps.val, target, isPrefix);
    if (cleaned !== ps.val) state.pushed[i] = { reg: ps.reg, val: cleaned };
  }
  if (state.ineqs.length > 0) {
    let anyDropped = false;
    for (let i = 0; i < state.ineqs.length; i++) {
      if (polyMatchesSym(state.ineqs[i]!.diff, target, isPrefix)) {
        anyDropped = true;
        break;
      }
    }
    if (anyDropped) {
      const kept: PolyIneq[] = [];
      for (let i = 0; i < state.ineqs.length; i++) {
        const iq = state.ineqs[i]!;
        if (!polyMatchesSym(iq.diff, target, isPrefix)) kept.push(iq);
      }
      state.ineqs = kept;
    }
  }
  for (let i = 0; i < state.xmmBounds.length; i++) {
    const xb = state.xmmBounds[i] ?? null;
    if (xb !== null && polyMatchesSym(xb.symMax, target, isPrefix)) {
      state.xmmBounds[i] = { lo: xb.lo, hi: xb.hi, nonNan: xb.nonNan, symMax: null };
    }
  }
  for (const [disp, slot] of state.stackSlots.entries()) {
    const cleaned = scrubRegValSym(slot.val, target, isPrefix);
    if (cleaned !== slot.val) {
      state.stackSlots.set(disp, { width: slot.width, val: cleaned });
    }
  }
  for (let i = 0; i < state.condSlots.length; i++) {
    const cs = state.condSlots[i]!;
    const cleaned = scrubRegValSym(cs.val, target, isPrefix);
    if (cleaned !== cs.val) {
      state.condSlots[i] = { guardDisp: cs.guardDisp, targetDisp: cs.targetDisp, width: cs.width, val: cleaned };
    }
  }
  if (state.flags !== null && state.flags.kind === "cmp" && state.flags.rhsSlotVal !== null) {
    const cleaned = scrubRegValSym(state.flags.rhsSlotVal, target, isPrefix);
    if (cleaned !== state.flags.rhsSlotVal && cleaned.tag === "int") {
      state.flags = { ...state.flags, rhsSlotVal: cleaned };
    }
  }
}

function stateVarMins(arch: ArchDescriptor, state: CatState): Map<string, number> {
  const m = new Map<string, number>();
  for (let i = 0; i < state.paramMin.length && i < arch.gpr64.length; i++) {
    const v = state.paramMin[i] as number;
    if (v > 0) m.set(arch.gpr64[i] as string, v);
  }
  return m;
}

/** Tightest upper bound on `reg` implied by any linear or digit-budget `AffineCap` in `state`. */
function affineCapUpper(arch: ArchDescriptor, state: CatState, reg: string): number | null {
  let best: number | null = null;
  for (const cap of state.affineCaps) {
    if (cap.kind === "linear") {
      if (cap.regA === reg && cap.coeffA > 0) {
        const bIdx = gprIdx(arch, cap.regB);
        const bv = bIdx >= 0 ? (state.regs[bIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (bv.tag === "int") {
          const bBound = cap.coeffB >= 0 ? (bv.lo >= 0 ? bv.lo : 0) : bv.hi;
          if (bBound <= MAX_TRACKED) {
            const rhs = cap.maxSum - cap.coeffB * bBound;
            if (rhs >= 0) {
              const hi = Math.floor(rhs / cap.coeffA);
              if (best === null || hi < best) best = hi;
            }
          }
        }
      } else if (cap.regB === reg && cap.coeffB > 0) {
        const aIdx = gprIdx(arch, cap.regA);
        const av = aIdx >= 0 ? (state.regs[aIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (av.tag === "int") {
          const aBound = cap.coeffA >= 0 ? (av.lo >= 0 ? av.lo : 0) : av.hi;
          if (aBound <= MAX_TRACKED) {
            const rhs = cap.maxSum - cap.coeffA * aBound;
            if (rhs >= 0) {
              const hi = Math.floor(rhs / cap.coeffB);
              if (best === null || hi < best) best = hi;
            }
          }
        }
      }
    } else if (cap.kind === "digits" && cap.countReg === reg) {
      // Invariant: `count + max(1, digits10(val)) + outerCoeff * outerReg <= maxSum`, so
      // `max(1, digits10(val)) >= 1` always bounds `count <= maxSum - 1 - outerCoeff * outerReg`.
      let rhs = cap.maxSum - 1;
      if (cap.outerReg !== null && cap.outerCoeff < 0) {
        const oIdx = gprIdx(arch, cap.outerReg);
        const ov = oIdx >= 0 ? (state.regs[oIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (ov.tag !== "int" || ov.hi > 1024) continue;
        rhs += (-cap.outerCoeff) * ov.hi;
      }
      if (rhs >= 0 && (best === null || rhs < best)) best = rhs;
    }
  }
  return best;
}

function affineCapLower(arch: ArchDescriptor, state: CatState, reg: string): number | null {
  let best: number | null = null;
  for (const cap of state.affineCaps) {
    if (cap.kind === "linearLo" && cap.regA === reg && cap.coeffA > 0) {
      const bIdx = gprIdx(arch, cap.regB);
      const bv = bIdx >= 0 ? (state.regs[bIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
      if (bv.tag === "int" && cap.coeffB < 0 && bv.lo >= 0 && bv.lo <= 1024) {
        const lo = Math.ceil((cap.minSum - cap.coeffB * bv.lo) / cap.coeffA);
        if (lo >= 0 && (best === null || lo > best)) best = lo;
      }
    }
  }
  return best;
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
  const xmmBounds: (XmmFloatBound | null)[] = [];
  for (let i = 0; i < arch.vectorRegs.length; i++) {
    xmmDefined.push(false);
    xmmBounds.push(null);
  }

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
            // Wide unsigned 64-bit integer: cannot fit in 32-bit interval, but has at most 20 base-10 digits.
            const wide = mkInt(0, MAX_TRACKED);
            wide.maxDigits10 = 20;
            regs[idx] = { tag: "other" };
            void wide;
          } else {
            const declared = limitValue(param.max, profile);
            const clamp = widthMax(param.width);
            const hi = declared < clamp ? declared : clamp;
            const sym = polyVar(param.reg, 1);
            const iv = mkInt(lo, hi, param.reg, 0, 1, param.reg, sym, sym);
            iv.ratioId = 0x40000 + idx;
            iv.maxDigits10 = maxDigits10(hi);
            regs[idx] = iv;
          }
        }
      } else if (idx >= 0 && param.width === 64 && param.signed) {
        // Signed 64-bit parameter (e.g. fmt_i64_dec): keep as "other" (negative values possible),
        // handled when tested with `test reg, reg; jns` / `neg reg`.
        regs[idx] = { tag: "other" };
      }
    } else if (param.kind === "f32" || param.kind === "f64" || param.kind === "vec4f") {
      const xIdx = xmmIdx(arch, param.reg);
      if (xIdx >= 0) xmmDefined[xIdx] = true;
    }
  }

  for (const param of contract.abi.params) {
    if (param.kind === "ptr" || param.kind === "struct_ptr") {
      const idx = gprIdx(arch, param.reg);
      if (idx >= 0) {
        const span = parseSpanSpec(param.span_bytes, paramMinMap);
        const spanPoly = spanExprToPoly(param.span_bytes);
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
          structType: param.kind === "struct_ptr" ? param.struct_type : null,
          spanPoly,
          offPoly: polyConst(0),
          offMaxPoly: polyConst(0),
          symWalks: [],
          symWalks2D: [],
          arenaStructParam: null,
          arenaCursorId: null,
          arenaAlignMask: null,
          arenaAlignOverflowOk: false,
          baseAlign: clampAlign(param.align),
          offAlign: MAX_ALIGN,
          absAlign: clampAlign(param.align),
        };
      }
    }
  }
  const paramEq: (string | null)[] = [];
  for (let i = 0; i < arch.gprCount; i++) paramEq.push(null);
  return {
    regs,
    pushed: [],
    frameBytes: 0,
    flags: null,
    xmmDefined,
    xmmBounds,
    paramMin,
    paramEq,
    stackSlots: new Map<number, StackSlotVal>(),
    condSlots: [],
    ineqs: [],
    affineCaps: [],
    arenaDescWritten: false,
    entryStackResidue:
      contract.abi.stack_align === 16 ? defaultEntryStackResidue(arch.callReturnPushBytes) : "mod8_any",
    regAlias: null,
    shrByCl: null,
    highZeroScan: null,
  };
}

function isSavedOnStack(state: CatState, reg: string, callerSavedRegs: ReadonlySet<string> | null = null): boolean {
  if (callerSavedRegs !== null && callerSavedRegs.has(reg)) {
    return true;
  }
  for (const slot of state.pushed) {
    if (slot.reg === reg) return true;
  }
  for (const slot of state.stackSlots.values()) {
    if (slot.width === 8 && slot.val.tag === "saved" && slot.val.origReg === reg) {
      return true;
    }
  }
  return false;
}

function collectSavedRegs(state: CatState, callerSavedRegs: ReadonlySet<string> | null): Set<string> {
  const out = new Set<string>();
  if (callerSavedRegs !== null) {
    for (const r of callerSavedRegs) out.add(r);
  }
  for (const slot of state.pushed) {
    out.add(slot.reg);
  }
  for (const slot of state.stackSlots.values()) {
    if (slot.width === 8 && slot.val.tag === "saved" && !slot.val.origReg.startsWith("$")) {
      out.add(slot.val.origReg);
    }
  }
  return out;
}

/** Collects all proven polynomial upper bounds on a pointer's current byte offset. */
function ptrOffsetMaxPolys(arch: ArchDescriptor, state: CatState, ptr: PtrRegVal): Poly[] {
  const out: Poly[] = [];
  if (ptr.offMaxPoly !== null) out.push(ptr.offMaxPoly);
  else if (ptr.offPoly !== null) out.push(ptr.offPoly);
  if (ptr.offHi !== null) {
    const c = polyConst(ptr.offHi);
    if (c !== null) out.push(c);
  }
  for (const sw of ptr.symWalks) {
    const cIdx = gprIdx(arch, sw.counterReg);
    const cv = cIdx >= 0 ? (state.regs[cIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    if (cv.tag === "int" && cv.lo >= 0) {
      const cPoly = cv.symMax ?? cv.symExact ?? (cv.lo === cv.hi ? polyConst(cv.hi) : null);
      if (cPoly !== null) {
        const prod = polyMul(cPoly, sw.stridePoly);
        if (prod !== null) {
          const sum = polyAdd(sw.initPoly, prod);
          if (sum !== null) out.push(sum);
        }
      }
    }
  }
  for (const sw2 of ptr.symWalks2D) {
    if (sw2.awaitingInnerReset) continue;
    const oIdx = gprIdx(arch, sw2.outerReg);
    const iIdx = gprIdx(arch, sw2.innerReg);
    const ov = oIdx >= 0 ? (state.regs[oIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    const iv = iIdx >= 0 ? (state.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    if (ov.tag === "int" && ov.lo >= 0 && iv.tag === "int" && iv.lo >= 0) {
      const oPoly = ov.symMax ?? ov.symExact;
      const iPoly = iv.symMax ?? iv.symExact;
      if (oPoly !== null && iPoly !== null) {
        const row = polyMul(oPoly, sw2.outerStridePoly);
        if (row !== null) {
          const lin = polyAdd(row, iPoly);
          if (lin !== null) {
            const scaled = polyScale(lin, sw2.innerStride);
            if (scaled !== null) {
              const total = polyAddConst(scaled, sw2.initConst);
              if (total !== null) out.push(total);
            }
          }
        }
      }
    }
  }
  return out;
}

function checkMemAccesses(
  insn: DecodedInsn,
  state: CatState,
  arch: ArchDescriptor,
  aux: VerifyAux,
): string | null {
  const varMins = stateVarMins(arch, state);
  for (const access of insn.memAccess) {
    if (access.ripRelative) {
      if (insn.opClass === "lea") {
        if (aux.roDataDefs !== undefined && aux.roDataDefs.has(insn.offset)) {
          continue;
        }
        return "RIP-relative lea targets bytes outside sealed PC-relative rodata";
      }
      if (access.kind !== "read") {
        return "RIP-relative write targets read-only rodata";
      }
      const roCtx = aux.rodataCtx ?? null;
      if (roCtx === null) {
        return "RIP-relative or absolute memory addressing is not allowed in catalog bundles";
      }
      const targetRel = insn.opClass === "ldr_lit" ? access.disp : insn.offset + insn.length + access.disp;
      if (targetRel < roCtx.rodataBase || targetRel + access.width > roCtx.rodataBase + roCtx.bytes) {
        return `RIP-relative read at relative offset ${String(targetRel)} (${String(access.width)} B) leaves sealed rodata [${String(roCtx.rodataBase)}, ${String(roCtx.rodataBase + roCtx.bytes)})`;
      }
      continue;
    }
    if (access.base === null) {
      return "RIP-relative or absolute memory addressing is not allowed in catalog bundles";
    }
    if (insn.opClass === "lea" || insn.opClass === "push" || insn.opClass === "pop") {
      continue;
    }
    if (archNormalizeReg(arch, access.base) === arch.stackReg) {
      if (access.index !== null) {
        return "indexed stack addressing is not allowed in catalog bundles";
      }
      const preAlloc =
        arch.id === "linux-aarch64" &&
        insn.writeback === "pre" &&
        insn.stackDelta < 0 &&
        (-insn.stackDelta) % 16 === 0
          ? -insn.stackDelta
          : 0;
      const effFrame = state.frameBytes + preAlloc;
      const effDisp = access.disp + preAlloc;
      if (effFrame > 0) {
        if (effDisp < 0 || effDisp + access.width > effFrame) {
          return `stack access [${arch.stackReg}${access.disp >= 0 ? "+" : ""}${String(access.disp)}] (${String(access.width)} B) leaves the ${String(effFrame)}-byte local frame`;
        }
      } else {
        if (effDisp < -arch.redZoneBytes || effDisp + access.width > 0) {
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

    const basePolys = ptrOffsetMaxPolys(arch, state, baseVal);

    // Fail-closed span check: every access (constant, offset, or indexed) must be proven
    // inside the parameter's declared span.
    if (
      baseVal.offLo === null ||
      (baseVal.offHi === null && walkMaxOffMinusSpan === null && basePolys.length === 0)
    ) {
      return `memory access through ${access.base} has an unproven offset into ${baseVal.paramReg}`;
    }
    let idxLo = 0;
    let idxHi = 0;
    let idxVal: IntRegVal | null = null;
    let idxSymMax: Poly | null = null;
    let idxExceedsU32 = false;
    if (access.index !== null) {
      const iIdx = gprIdx(arch, access.index);
      const rawIdx = iIdx >= 0 ? (state.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
      if (rawIdx.tag !== "int") {
        return `indexed memory access through ${access.index}, which has no proven bound for ${baseVal.paramReg}`;
      }
      if (rawIdx.lo < 0) {
        return `indexed memory access through ${access.index} may be negative`;
      }
      // An AArch64 `SXTW` index sign-extends the index's low 32 bits, so a value with bit 31
      // set becomes a negative 64-bit offset even though the register's canonical interval is
      // non-negative. The offset is only usable once the index is proven to fit in a
      // non-negative 32-bit range, which is the leaf verifier's rule in `bounds.ts`.
      if (access.indexSigned32 === true && rawIdx.hi > 0x7fffffff) {
        return `signed 32-bit indexed access through ${access.index} may sign-extend negative`;
      }
      let effHi = rawIdx.hi;
      const capHi = affineCapUpper(arch, state, archNormalizeReg(arch, access.index));
      if (capHi !== null && capHi < effHi) {
        effHi = capHi;
      }
      if (effHi > MAX_TRACKED || effHi * access.scale > MAX_TRACKED) {
        idxExceedsU32 = true;
      }
      idxVal = rawIdx;
      idxLo = rawIdx.lo * access.scale;
      idxHi = idxExceedsU32 ? Number.MAX_SAFE_INTEGER : effHi * access.scale;
      idxSymMax = rawIdx.symMax ?? rawIdx.symExact;
      if (capHi !== null) {
        const capPoly = polyConst(capHi);
        if (capPoly !== null && idxSymMax === null) idxSymMax = capPoly;
      }
    }

    const startLo = baseVal.offLo + idxLo + access.disp;
    if (startLo < 0) {
      return `memory access at offset ${String(startLo)} starts before ${baseVal.paramReg}`;
    }

    // Check polynomial span proof when `baseVal.spanPoly` is known.
    let provenByPoly = false;
    if (baseVal.spanPoly !== null && basePolys.length > 0) {
      let scaledIdxPoly: Poly | null = polyConst(0);
      if (access.index !== null) {
        if (idxSymMax !== null) {
          scaledIdxPoly = polyScale(idxSymMax, access.scale);
        } else if (!idxExceedsU32) {
          scaledIdxPoly = polyConst(idxHi);
        } else {
          scaledIdxPoly = null;
        }
      }
      if (scaledIdxPoly !== null) {
        for (const bp of basePolys) {
          const sum = polyAdd(bp, scaledIdxPoly);
          if (sum === null) continue;
          const endPoly = polyAddConst(sum, access.disp + access.width);
          if (endPoly !== null && polyProvesLeq(endPoly, baseVal.spanPoly, varMins, state.ineqs)) {
            provenByPoly = true;
            break;
          }
        }
      }
    }
    if (provenByPoly) {
      continue;
    }

    if (baseVal.fixedSpan !== null) {
      if (walkMaxOffMinusSpan !== null && walkMaxOffMinusSpan + access.disp + access.width <= 0) {
        continue;
      }
      if (baseVal.offHi === null) {
        return `memory access through ${access.base} has an unproven upper offset into ${baseVal.paramReg}`;
      }
      if (idxExceedsU32) {
        return `indexed memory access through ${access.index} exceeds tracked span bounds`;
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
    const paramIdx = baseVal.spanParamReg !== null ? gprIdx(arch, baseVal.spanParamReg) : -1;
    const liveMin = paramIdx >= 0 ? (state.paramMin[paramIdx] as number) * baseVal.spanScale : baseVal.spanMin;
    const eqParam = paramIdx >= 0 ? (state.paramEq[paramIdx] ?? null) : null;
    const eqIdx = eqParam !== null ? gprIdx(arch, eqParam) : -1;
    const eqMin = eqIdx >= 0 ? (state.paramMin[eqIdx] as number) * baseVal.spanScale : 0;
    const minSpan = Math.max(liveMin, eqMin, baseVal.spanMin);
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
    if (provenByRel) {
      continue;
    }
    if (idxExceedsU32) {
      return `indexed memory access through ${access.index} exceeds tracked span bounds`;
    }
    const startHi = baseVal.offHi + idxHi + access.disp;
    const provenByMin = startHi + access.width <= minSpan;

    if (!provenByMin) {
      return `memory access through ${access.base} is not proven within the declared span of ${baseVal.paramReg}`;
    }
  }
  return null;
}

/** An AVX-512 opmask register (`k0`-`k7`). */
function isKmaskReg(reg: string): boolean {
  return /^k[0-7]$/.test(reg);
}

/**
 * Whether an instruction writes an AVX-512 opmask.
 *
 * `write`: the destination is a `k` register (kmov into k, the kand/kor/kxor/kxnor/knot/kadd/
 * kshift/kunpck family, EVEX compares into k).
 * `read`: the opmask is only read — ktest/kortest write flags, and a kmov whose destination is a
 * GPR or memory only reads the mask.
 * `unknown`: a mask-producing opcode whose destination the decoder could not name, which the
 * caller must refuse rather than assume harmless.
 */
function maskWriteVerdict(insn: DecodedInsn, arch: ArchDescriptor): "write" | "read" | "unknown" {
  for (const written of insn.writesRegs) {
    if (isKmaskReg(archNormalizeReg(arch, written))) return "write";
  }
  if (/^k(ortest|test)/.test(insn.opName)) return "read";
  if (insn.dstReg !== null && !isKmaskReg(insn.dstReg)) return "read";
  if (insn.opClass === "kmask" || insn.opClass === "evex_cmp") return "unknown";
  return "read";
}

function checkClobbers(
  insn: DecodedInsn,
  state: CatState,
  contract: RoutineContract,
  arch: ArchDescriptor,
  callerSavedRegs: ReadonlySet<string> | null = null,
): string | null {
  if (
    insn.flagEffect !== "none" &&
    (contract.abi.preserves.indexOf("flags") >= 0 || contract.abi.clobbers.indexOf("flags") < 0)
  ) {
    return `modifies flags via ${insn.opName}, which contract declares in abi.preserves`;
  }
  // A masked opcode whose destination the decoder cannot name could still clobber a promised
  // mask register, so refuse rather than assume the write set is complete.
  const preservesAnyMask = contract.abi.preserves.some((reg) => isKmaskReg(reg));
  if (preservesAnyMask && maskWriteVerdict(insn, arch) === "unknown") {
    return `cannot prove ${insn.opName} leaves the preserved AVX-512 mask registers unchanged`;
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
      // AAPCS64 gives `v8`-`v15` (low halves `d8`-`d15`) to the caller, so a catalog routine
      // may not write them at all. The catalog model tracks no vector state, so it cannot
      // prove a save and restore the way it does for the callee-saved GPRs; refusing the
      // write is the fail-closed answer, and it matches the leaf verifier.
      if (arch.calleeSavedSimd.indexOf(canon) >= 0) {
        return `writes ${canon}, which AAPCS64 requires a callee to preserve`;
      }
      if (contract.abi.preserves.indexOf(canon) >= 0) {
        return `writes ${canon}, which contract declares in abi.preserves`;
      }
      if (contract.schema === "zerolang-contract-v2" && contract.abi.clobbers.indexOf(canon) < 0) {
        return `writes ${canon}, which is not declared in abi.clobbers`;
      }
      continue;
    }
    if (isKmaskReg(canon)) {
      if (contract.abi.preserves.indexOf(canon) >= 0) {
        return `writes ${canon}, which contract declares in abi.preserves`;
      }
      const anyMaskPreserved = contract.abi.preserves.some((reg) => isKmaskReg(reg));
      if (anyMaskPreserved && contract.abi.clobbers.indexOf(canon) < 0) {
        return `writes ${canon}, which the contract does not declare in abi.clobbers`;
      }
      if (contract.schema === "zerolang-contract-v2" && contract.abi.clobbers.indexOf(canon) < 0) {
        return `writes ${canon}, which is not declared in abi.clobbers`;
      }
      continue;
    }
    if (arch.gpr64.indexOf(canon) >= 0) {
      if (canon === arch.stackReg) continue;
      if (contract.abi.clobbers.indexOf(canon) < 0 && !isSavedOnStack(state, canon, callerSavedRegs)) {
        return `writes ${canon}, which contract declares in abi.preserves without saving it on the stack`;
      }
    }
  }
  return null;
}

function resolveParamRegByReg(
  contract: RoutineContract,
  refReg: string,
  expectedKind: "int" | "ptr",
): string | null {
  for (let i = 0; i < contract.abi.params.length; i++) {
    const param = contract.abi.params[i]!;
    if (param.reg !== refReg) continue;
    if (expectedKind === "int" && param.kind === "int") return param.reg;
    if (expectedKind === "ptr" && (param.kind === "ptr" || param.kind === "struct_ptr")) return param.reg;
  }
  return null;
}

function checkReturnPostconditions(
  arch: ArchDescriptor,
  state: CatState,
  contract: RoutineContract,
  aux: VerifyAux,
): { code: string; message: string } | null {
  const shadowed = findShadowedParamRegister(contract);
  if (shadowed !== null) {
    return {
      code: "contract-violation",
      message: `parameter ${shadowed.paramName} (${shadowed.paramReg}) shadows an architectural register name`,
    };
  }
  const profile = profileForContract(contract);
  for (const ret of contract.abi.returns) {
    const problem = checkOneReturn(arch, state, contract, ret, profile, aux);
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
  aux: VerifyAux,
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
      if (value.tag === "ptr" || value.tag === "arena_end") {
        return { code: "return-value", message: `return ${ret.name} (${ret.reg}) is declared an integer but holds a pointer` };
      }
      return null;
    }
    if (value.tag === "ptr" || value.tag === "arena_end") {
      return { code: "return-value", message: `return ${ret.name} (${ret.reg}) is declared an integer but holds a pointer` };
    }
    const clamp = widthMax(ret.width);
    const declared = limitValue(ret.max, profile);
    const hi = declared < clamp ? declared : clamp;
    if (value.tag === "other" || value.tag === "neg64") {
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
    let effHi = value.hi;
    const capHi = affineCapUpper(arch, state, ret.reg);
    if (capHi !== null && capHi < effHi) effHi = capHi;
    const retSym = value.symMax ?? value.symExact;
    if (retSym !== null) {
      const pMax = new Map<string, number>();
      const pMin = new Map<string, number>();
      for (const p of contract.abi.params) {
        if (p.kind === "int" && p.min >= 0 && !isWideU64Param(p.width, p.max)) {
          const lim = limitValue(p.max, profile);
          const cap = widthMax(p.width);
          pMax.set(p.reg, lim < cap ? lim : cap);
          pMin.set(p.reg, p.min);
        }
      }
      let sum = 0;
      let validPoly = true;
      for (let ti = 0; ti < retSym.length; ti++) {
        const term = retSym[ti]!;
        let termVal = term.coeff;
        for (let vi = 0; vi < term.vars.length; vi++) {
          const vn = term.vars[vi] as string;
          const bound = term.coeff >= 0 ? pMax.get(vn) : pMin.get(vn);
          if (bound === undefined) {
            validPoly = false;
            break;
          }
          termVal *= bound;
          if (!Number.isSafeInteger(termVal)) {
            validPoly = false;
            break;
          }
        }
        if (!validPoly) break;
        sum += termVal;
        if (!Number.isSafeInteger(sum)) {
          validPoly = false;
          break;
        }
      }
      if (validPoly && sum >= 0 && sum < effHi) {
        effHi = sum;
      }
    }
    const unboundedU64Ret =
      ret.width === 64 && !ret.signed && ret.max === "profile.max_u64";
    if (value.lo < ret.min || (!unboundedU64Ret && effHi > hi)) {
      return {
        code: "return-range-violation",
        message: `return ${ret.name} (${ret.reg}) can be ${String(value.lo)}..${String(effHi)}, outside declared ${String(ret.min)}..${String(hi)}`,
      };
    }
    if (ret.max_param !== undefined) {
      const paramReg = resolveParamRegByReg(contract, ret.max_param, "int");
      if (paramReg === null) {
        return {
          code: "contract-violation",
          message: `return ${ret.name} (${ret.reg}) max_param ${ret.max_param} does not reference a declared integer parameter register`,
        };
      }
      const pIdx = gprIdx(arch, paramReg);
      const liveMin = pIdx >= 0 ? (state.paramMin[pIdx] as number) : 0;
      const eqParam = pIdx >= 0 ? (state.paramEq[pIdx] ?? null) : null;
      const provenByMin = effHi <= liveMin;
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
  // ptr_alias: resolve strictly by declared pointer parameter register and reject name/register shadowing.
  const aliasedReg = resolveParamRegByReg(contract, ret.same_as_param, "ptr");
  if (aliasedReg === null) {
    return {
      code: "contract-violation",
      message: `return ${ret.name} (${ret.reg}) same_as_param ${ret.same_as_param} does not reference a declared pointer parameter register`,
    };
  }
  const shadowedParam = contract.abi.params.find(
    (p) => p.name === ret.same_as_param && p.reg !== ret.same_as_param,
  );
  if (shadowedParam !== undefined) {
    return {
      code: "return-value",
      message: `parameter '${shadowedParam.name}' on '${shadowedParam.reg}' shadows pointer alias register '${ret.same_as_param}'`,
    };
  }
  if (value.tag !== "ptr" || value.paramReg !== aliasedReg || value.nullable || value.offLo !== 0 || value.offHi !== 0) {
    return {
      code: "return-value",
      message: `return ${ret.name} (${ret.reg}) is not proven to alias parameter register ${aliasedReg} at offset 0`,
    };
  }
  return null;
}

function writeGpr(arch: ArchDescriptor, state: CatState, reg: string, sub: string | null, val: CatRegVal): void {
  const norm = archNormalizeReg(arch, reg);
  const idx = gprIdx(arch, norm);
  if (idx < 0) return;
  clearZeroScanFactsForReg(state, norm);
  if (sub === null || sub === "full64") {
    state.regs[idx] = val;
    return;
  }
  if (sub === "low32") {
    if (val.tag === "int" && val.lo >= 0 && val.hi <= 0xffffffff) {
      if (val.pow2MaskOf !== null || val.notPow2MaskOf !== null) {
        const copy = copyRegVal(val) as IntRegVal;
        copy.pow2MaskOf = null;
        copy.notPow2MaskOf = null;
        state.regs[idx] = copy;
      } else {
        state.regs[idx] = val;
      }
    } else {
      state.regs[idx] = mkInt(0, 0xffffffff);
    }
    return;
  }
  const old = state.regs[idx] as CatRegVal;
  const zeroed = old.tag === "int" && old.lo === 0 && old.hi === 0;
  if (zeroed && val.tag === "int" && val.lo >= 0) {
    if ((sub === "low8" && val.hi <= 255) || (sub === "low16" && val.hi <= 65535)) {
      if (val.pow2MaskOf !== null || val.notPow2MaskOf !== null) {
        const copy = copyRegVal(val) as IntRegVal;
        copy.pow2MaskOf = null;
        copy.notPow2MaskOf = null;
        state.regs[idx] = copy;
      } else {
        state.regs[idx] = val;
      }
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
    return val.tag === "int" && val.lo >= 0 && val.hi <= 255 ? val : mkInt(0, 255);
  }
  if (sub === "low16") {
    return val.tag === "int" && val.lo >= 0 && val.hi <= 65535 ? val : mkInt(0, 65535);
  }
  if (sub === "low32") {
    return val.tag === "int" && val.lo >= 0 && val.hi <= 0xffffffff ? val : mkInt(0, 0xffffffff);
  }
  return val;
}

function catFlagFactFor(arch: ArchDescriptor, state: CatState, insn: DecodedInsn): CatFlagFact | null {
  if (insn.opName === "ucomiss" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
    const lXmm = xmmIdx(arch, archNormalizeReg(arch, insn.dstReg));
    const rXmm = xmmIdx(arch, archNormalizeReg(arch, insn.srcReg));
    if (lXmm >= 0 && rXmm >= 0) {
      return { kind: "ucomiss", lhsXmm: lXmm, rhsXmm: rXmm };
    }
    return null;
  }
  if (insn.opWidth === 128 || insn.opWidth === 256 || insn.opWidth === 512) return null;
  // AArch64 `cmp` compares `Rn` against `Rm` or an immediate and writes no destination
  // register, so the two compared values are `srcReg` and `srcReg2`/`immediate`. The decoder
  // reports `flagEffect: "cmp"` only for the identity forms (`subs xzr, Rn, Rm` without a
  // shift, and `subs xzr, Rn, #imm`), so no operand modifier has to be applied, and `cmn`
  // stays unmodeled because the decoder reports it as a plain flag clobber. The fact carries
  // the instruction width: a 32-bit compare only refines a value the domain already holds
  // inside 32 bits (a wider one is tracked as unknown, and the refiner then refuses to narrow
  // it), so a narrow compare never bounds a wider register.
  if (
    arch.id === "linux-aarch64" &&
    insn.flagEffect === "cmp" &&
    insn.dstReg === null &&
    insn.srcReg !== null &&
    insn.memAccess.length === 0
  ) {
    const lhsReg = archNormalizeReg(arch, insn.srcReg);
    const narrowSub = insn.opWidth === 32 ? "low32" : null;
    const rhsReg = insn.srcReg2 !== null ? archNormalizeReg(arch, insn.srcReg2) : null;
    const rhsImm =
      rhsReg === null && insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED
        ? insn.immediate
        : null;
    if (rhsReg === null && rhsImm === null) return null;
    return {
      kind: "cmp",
      width: insn.opWidth,
      lhsReg,
      lhsSub: narrowSub,
      rhsReg,
      rhsSub: narrowSub,
      rhsImm,
      rhsSlotVal: null,
    };
  }
  if (insn.flagEffect === "cmp" && insn.dstReg !== null && insn.dstSubReg !== "high8" && insn.srcSubReg !== "high8") {
    const lhsReg = archNormalizeReg(arch, insn.dstReg);
    if (insn.memAccess.length === 0) {
      const rhsReg = insn.srcReg !== null ? archNormalizeReg(arch, insn.srcReg) : null;
      const rhsImm = insn.srcReg === null && insn.immediate !== null && insn.immediate >= 0 ? insn.immediate : null;
      if (rhsReg === null && rhsImm === null) return null;
      return { kind: "cmp", width: insn.opWidth, lhsReg, lhsSub: insn.dstSubReg, rhsReg, rhsSub: insn.srcSubReg, rhsImm, rhsSlotVal: null };
    }
    if (insn.memAccess.length === 1 && insn.srcReg === null) {
      const m = insn.memAccess[0]!;
      if (m.kind === "read" && m.base !== null && m.index === null) {
        const baseNorm = archNormalizeReg(arch, m.base);
        // Comparing against a tracked local stack spill slot: `cmp reg, [rsp + disp]`.
        if (baseNorm === arch.stackReg) {
          const slot = state.stackSlots.get(m.disp);
          if (slot !== undefined && slot.width === m.width && slot.val.tag === "int") {
            return {
              kind: "cmp",
              width: insn.opWidth,
              lhsReg,
              lhsSub: insn.dstSubReg,
              rhsReg: null,
              rhsSub: null,
              rhsImm: null,
              rhsSlotVal: copyRegVal(slot.val) as IntRegVal,
            };
          }
          return null;
        }
        // Comparing an arena end-check candidate against `[arena_v1 + 16]` (`arena.end`).
        const bIdx = gprIdx(arch, baseNorm);
        const bv = bIdx >= 0 ? (state.regs[bIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        const lIdx = gprIdx(arch, lhsReg);
        const lv = lIdx >= 0 ? (state.regs[lIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (
          !state.arenaDescWritten &&
          bv.tag === "ptr" &&
          bv.structType === "arena_v1" &&
          bv.offLo === 0 &&
          bv.offHi === 0 &&
          m.disp === 16 &&
          m.width === 8 &&
          lv.tag === "arena_end" &&
          lv.arenaStructParam === bv.paramReg &&
          lv.overflowOk
        ) {
          return { kind: "cmpArenaEnd", lhsReg, arenaStructParam: bv.paramReg };
        }
      }
    }
    return null;
  }
  if (insn.flagEffect === "test" && insn.memAccess.length === 0 && insn.dstReg !== null && insn.dstSubReg !== "high8" && insn.srcSubReg !== "high8") {
    const dNorm = archNormalizeReg(arch, insn.dstReg);
    if (insn.srcReg === null && insn.immediate !== null && state.shrByCl !== null && state.shrByCl.dstReg === dNorm) {
      const bits = maskBitWidth(insn.immediate);
      if (bits > 0) {
        return { kind: "testShrMask", valReg: state.shrByCl.valReg, shiftReg: "rcx", bits };
      }
      return null;
    }
    if (insn.srcReg === null) return null;
    const sNorm = archNormalizeReg(arch, insn.srcReg);
    if (dNorm === sNorm && insn.dstReg === insn.srcReg && insn.dstSubReg === insn.srcSubReg) {
      return { kind: "testSelf", width: insn.opWidth, reg: dNorm, sub: insn.dstSubReg };
    }
    // `test rcx, rdx` checking power-of-two `(rdx - 1) & rdx == 0`.
    const dIdx = gprIdx(arch, dNorm);
    const sIdx = gprIdx(arch, sNorm);
    const dv = dIdx >= 0 ? (state.regs[dIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    const sv = sIdx >= 0 ? (state.regs[sIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    if (insn.opWidth === 64 && dv.tag === "int" && dv.pow2MaskOf === "cand:" + sNorm && sv.tag === "int" && sv.lo >= 1) {
      return { kind: "testPow2", maskReg: dNorm, valReg: sNorm, id: insn.offset + 1 };
    }
    if (insn.opWidth === 64 && sv.tag === "int" && sv.pow2MaskOf === "cand:" + dNorm && dv.tag === "int" && dv.lo >= 1) {
      return { kind: "testPow2", maskReg: sNorm, valReg: dNorm, id: insn.offset + 1 };
    }
    return null;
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

function refineCatalogBranch(
  arch: ArchDescriptor,
  state: CatState,
  cc: string,
  aux: VerifyAux | null = null,
  insnIdx: number = -1,
): CatState | null {
  const flags = state.flags;
  if (flags === null) return copyState(state);
  const next = copyState(state);

  if (flags.kind === "testPow2") {
    if (cc === "e") {
      // Confirmed `(val - 1) & val == 0` with `val >= 1`, so `mask = val - 1 = 2^k - 1`.
      const mIdx = gprIdx(arch, flags.maskReg);
      if (mIdx >= 0) {
        const mv = next.regs[mIdx] as CatRegVal;
        if (mv.tag === "int") {
          const copy = copyRegVal(mv) as IntRegVal;
          copy.pow2MaskOf = "pow2:" + flags.valReg + ":" + String(flags.id);
          next.regs[mIdx] = copy;
        }
      }
    }
    return next;
  }

  if (flags.kind === "carryAdd") {
    // `jb` / `jc` tests CF == 1 (unsigned wrap); `jae` / `jnc` / `jnb` tests CF == 0 (no wrap).
    if (cc === "ae" || cc === "nb" || cc === "nc") {
      const idx = gprIdx(arch, flags.reg);
      if (idx >= 0) {
        const v = next.regs[idx] as CatRegVal;
        if (flags.isArenaAlign && v.tag === "ptr" && v.arenaAlignMask !== null) {
          next.regs[idx] = { ...v, arenaAlignOverflowOk: true };
        } else if (flags.isArenaEnd && v.tag === "arena_end") {
          next.regs[idx] = { ...v, overflowOk: true };
        }
      }
    }
    return next;
  }

  if (flags.kind === "cmpArenaEnd") {
    // `cmp r8, [rdi+16]; ja fail`: on fallthrough (`be` / `na`), `r8 <= arena.end`!
    // Certify ONLY registers holding the exact cursor value (`arenaCursorId === lv.cursorId`)
    // at offset 0 that was used to compute `r8 = cursor + size`.
    if (cc === "be" || cc === "na" || cc === "b" || cc === "c" || cc === "e") {
      const lIdx = gprIdx(arch, flags.lhsReg);
      const lv = lIdx >= 0 ? (next.regs[lIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
      if (lv.tag === "arena_end" && lv.overflowOk && lv.arenaStructParam === flags.arenaStructParam) {
        const spanP = polyVar(lv.spanParamReg, lv.spanScale);
        for (let ri = 0; ri < 16; ri++) {
          const bv = next.regs[ri] as CatRegVal;
          if (
            bv.tag === "ptr" &&
            bv.arenaStructParam === flags.arenaStructParam &&
            bv.arenaCursorId === lv.cursorId &&
            !bv.nullable &&
            bv.arenaAlignMask === null &&
            bv.offLo === 0 &&
            bv.offHi === 0
          ) {
            next.regs[ri] = {
              ...bv,
              regions: ["arena"],
              spanParamReg: lv.spanParamReg,
              spanScale: lv.spanScale,
              spanPoly: spanP,
              offLo: 0,
              offHi: 0,
              offPoly: polyConst(0),
              offMaxPoly: polyConst(0),
              nullable: false,
            };
          }
        }
      }
    }
    return next;
  }

  if (flags.kind === "testShrMask") {
    if (cc === "e") {
      const sIdx = gprIdx(arch, flags.shiftReg);
      const sVal = sIdx >= 0 ? (next.regs[sIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
      if (sVal.tag === "int") {
        const isBase = sVal.lo === 64 - flags.bits && sVal.hi === 64 - flags.bits;
        const isStep =
          next.highZeroScan !== null &&
          next.highZeroScan.valReg === flags.valReg &&
          next.highZeroScan.shiftReg === flags.shiftReg &&
          next.highZeroScan.bits === flags.bits &&
          next.highZeroScan.aboveOffset === flags.bits;
        if (isBase || isStep) {
          next.highZeroScan = {
            valReg: flags.valReg,
            shiftReg: flags.shiftReg,
            bits: flags.bits,
            aboveOffset: 0,
          };
        }
      }
    }
    return next;
  }

  if (flags.kind === "subImm") {
    const idx = gprIdx(arch, flags.reg);
    if (idx < 0) return next;
    const held = next.regs[idx] as CatRegVal;
    if (held.tag !== "int") return next;
    const align = flags.nonNegAlign ?? Math.min(held.align, exactAlign(flags.imm));
    if (cc === "ns") {
      if (flags.width === 32 && flags.nonNegHi !== null) {
        const nHi = Math.min(flags.nonNegHi, held.hi);
        const rebuilt = mkInt(0, nHi, null, null, align);
        next.regs[idx] = rebuilt;
        if (flags.pendingLinear !== undefined) {
          for (let pi = 0; pi < flags.pendingLinear.length; pi++) {
            const p = flags.pendingLinear[pi]!;
            const nextMax = p.preMaxSum - p.coeff * flags.imm;
            if (nextMax >= 0 && nextMax <= 4096) {
              addAffineCap(next, {
                kind: "linear",
                regA: p.regA,
                coeffA: p.coeffA,
                regB: p.regB,
                coeffB: p.coeffB,
                maxSum: nextMax,
              });
            }
          }
        }
        return next;
      }
      if (held.hi > signMax(flags.width)) return next;
      const nLo = Math.max(0, held.lo);
      const nHi = Math.min(signMax(flags.width), held.hi);
      if (nLo > nHi) return null;
      const rebuilt = mkInt(nLo, nHi, null, null, align);
      next.regs[idx] = rebuilt;
    } else if (cc === "s") {
      // If an inductive upper-zero-bits scan just proved bits >= shift_old (= 0) of `valReg`
      // are all 0, and `valReg` is proven nonzero (`lo >= 1`), this negative-shift fallthrough
      // is unreachable (contradicts `valReg != 0`).
      if (
        flags.subFromAlignedNonNeg === true &&
        next.highZeroScan !== null &&
        next.highZeroScan.shiftReg === flags.reg &&
        next.highZeroScan.aboveOffset === next.highZeroScan.bits &&
        flags.imm === next.highZeroScan.bits
      ) {
        const vIdx = gprIdx(arch, next.highZeroScan.valReg);
        const vVal = vIdx >= 0 ? (next.regs[vIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (vVal.tag === "int" && vVal.lo >= 1) {
          return null;
        }
      }
      // On `s` exit from `sub target, imm`, `target_before >= 0` was proven, so for any pending
      // linear cap `coeffA * regA + coeffB * regB <= preMaxSum` with positive coefficients,
      // the non-target register satisfies `otherCoeff * other <= preMaxSum`!
      if (flags.pendingLinear !== undefined) {
        for (let pi = 0; pi < flags.pendingLinear.length; pi++) {
          const p = flags.pendingLinear[pi]!;
          if (p.coeffA > 0 && p.coeffB > 0) {
            const otherReg = p.target === p.regA ? p.regB : p.regA;
            const otherCoeff = p.target === p.regA ? p.coeffB : p.coeffA;
            const boundHi = Math.floor(p.preMaxSum / otherCoeff);
            const oIdx = gprIdx(arch, otherReg);
            if (oIdx >= 0) {
              const ov = next.regs[oIdx] as CatRegVal;
              if (ov.tag === "int" && ov.lo >= 0 && boundHi < ov.hi) {
                if (ov.lo > boundHi) return null;
                const copy = copyRegVal(ov) as IntRegVal;
                copy.hi = boundHi;
                next.regs[oIdx] = copy;
              }
            }
          }
        }
      }
      if (flags.width === 32) {
        // 32-bit write zero-extended to u32; never narrow a 64-bit register to negative values.
        return next;
      }
      if (held.hi > signMax(flags.width)) return next;
      const nLo = held.lo;
      const nHi = Math.min(-1, held.hi);
      if (nLo > nHi) return null;
      let adjLo = nLo;
      let adjHi = nHi;
      if (align > 1) {
        adjLo = Math.ceil(adjLo / align) * align;
        adjHi = Math.floor(adjHi / align) * align;
      }
      if (adjLo > adjHi) return null;
      const rebuilt = mkInt(adjLo, adjHi, null, null, align);
      next.regs[idx] = rebuilt;
    } else if (cc === "e") {
      if (held.lo > 0 || held.hi < 0) return null;
      next.regs[idx] = mkInt(0, 0, null, null, MAX_ALIGN);
    } else if (cc === "ne") {
      if (held.lo === 0) {
        let nextLo = 1;
        if (held.align > 1 && held.hi <= MAX_TRACKED) {
          nextLo = Math.ceil(nextLo / held.align) * held.align;
        }
        if (nextLo > held.hi) return null;
        const copy = copyRegVal(held) as IntRegVal;
        copy.lo = nextLo;
        next.regs[idx] = copy;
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

  if (flags.kind === "ucomiss") {
    const lb = next.xmmBounds[flags.lhsXmm] ?? null;
    const rb = next.xmmBounds[flags.rhsXmm] ?? null;
    if (rb !== null && rb.nonNan) {
      if (cc === "ae" || cc === "nb" || cc === "nc" || cc === "a" || cc === "nbe") {
        // CF == 0 guarantees lhs is NOT NaN AND lhs >= rhs!
        const lo = lb !== null ? Math.max(lb.lo, rb.lo) : rb.lo;
        const hi = lb !== null ? lb.hi : Number.POSITIVE_INFINITY;
        next.xmmBounds[flags.lhsXmm] = { lo, hi, nonNan: true, symMax: lb !== null ? lb.symMax : null };
      } else if (cc === "be" || cc === "na") {
        // Fallthrough of `ja`: either lhs <= rhs OR unordered (NaN).
        const lo = lb !== null ? lb.lo : Number.NEGATIVE_INFINITY;
        const hi = lb !== null ? Math.min(lb.hi, rb.hi) : rb.hi;
        const symMax = rb.symMax ?? (lb !== null ? lb.symMax : null);
        next.xmmBounds[flags.lhsXmm] = { lo, hi, nonNan: lb !== null && lb.nonNan, symMax };
      }
    }
    return next;
  }

  if (flags.kind === "testSelf" || flags.kind === "zeroFlag") {
    const idx = gprIdx(arch, flags.reg);
    if (idx < 0) return next;
    const held = next.regs[idx] as CatRegVal;
    // Signed non-negative refinement on `test r32, r32; jge` / `jns` (OF=0, SF=0 => [0, 2^31-1]).
    // Only narrow the full 64-bit register when upper 32 bits are already proven zero/signed-32-bit!
    if ((cc === "ge" || cc === "nl" || cc === "ns") && flags.kind === "testSelf") {
      if (flags.width === 32) {
        if (held.tag === "int" && held.lo >= -0x80000000 && held.hi <= 0xffffffff) {
          const nLo = Math.max(0, held.lo);
          const nHi = Math.min(0x7fffffff, held.hi);
          if (nLo > nHi) return null;
          const copy = copyRegVal(held) as IntRegVal;
          copy.lo = nLo;
          copy.hi = nHi;
          next.regs[idx] = copy;
        }
        return next;
      }
      if (flags.width === 64 && held.tag === "other") {
        // Non-negative signed 64-bit integer: [0, 2^63 - 1] (at most 19 base-10 digits).
        const wid = 0x40000 + idx;
        clearRatioIdRefs(next, wid);
        const iv = mkInt(0, Number.MAX_SAFE_INTEGER);
        iv.maxDigits10 = 19;
        iv.ratioId = wid;
        next.regs[idx] = iv;
        for (let ci = 0; ci < 16; ci++) {
          if (ci === idx) continue;
          const cv = next.regs[ci] as CatRegVal;
          if (cv.tag === "int" && cv.lo >= 0 && cv.hi <= 4) {
            addAffineCap(next, { kind: "digits", countReg: arch.gpr64[ci] as string, valReg: flags.reg, valId: wid, maxSum: cv.hi + 19, outerReg: null, outerCoeff: 0, awaitingNonZero: false, valClobbered: false });
          }
        }
        return next;
      }
      return next;
    }
    if ((cc === "l" || cc === "nge" || cc === "s") && flags.kind === "testSelf") {
      if (flags.width === 64 && (held.tag === "other" || (held.tag === "int" && !isFiniteHi(held.hi)))) {
        next.regs[idx] = { tag: "neg64" };
      }
      return next;
    }
    if (cc !== "e" && cc !== "ne") return next;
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
    if (held.tag === "int" && (flags.width === 64 || (held.lo >= 0 && held.hi <= widthMax(flags.width)))) {
      if (cc === "e") {
        if (held.lo > 0 || held.hi < 0) return null;
        const zero = mkInt(0, 0, held.relReg, held.relMaxOff, MAX_ALIGN, held.exactParam);
        zero.maxDigits10 = 0;
        zero.ratioId = held.ratioId;
        next.regs[idx] = zero;
        // When `valReg == 0` with matching `valId`, `count + max(1, d0(0)) <= maxSum` implies
        // `count + outerCoeff * outerReg <= maxSum - 1`!
        for (const cap of next.affineCaps) {
          if (
            cap.kind === "digits" &&
            cap.valReg === flags.reg &&
            cap.outerReg !== null &&
            !cap.valClobbered &&
            cap.valId !== 0 &&
            held.ratioId === cap.valId &&
            cap.maxSum >= 1
          ) {
            addAffineCap(next, {
              kind: "linear",
              regA: cap.countReg,
              coeffA: 1,
              regB: cap.outerReg,
              coeffB: cap.outerCoeff,
              maxSum: cap.maxSum - 1,
            });
          }
        }
      } else if (held.lo < 0) {
        // Signed 64-bit nonzero refinement: negative values are already nonzero, so
        // nonzero does not imply positive and must never clamp `lo` to `1` or prune.
        if (held.hi === 0) {
          const copy = copyRegVal(held) as IntRegVal;
          copy.hi = -1;
          if (copy.align > 1) copy.align = 1;
          next.regs[idx] = copy;
        }
      } else {
        let nextLo = Math.max(held.lo, 1);
        if (held.align > 1 && nextLo > 0 && held.hi <= MAX_TRACKED) {
          nextLo = Math.ceil(nextLo / held.align) * held.align;
        }
        if (nextLo > held.hi) return null;
        const copy = copyRegVal(held) as IntRegVal;
        copy.lo = nextLo;
        next.regs[idx] = copy;
        // Confirming `valReg >= 1` after `mov valReg, div10(val_old)` proves `val_old >= 10`,
        // so `max(1, d0(valReg)) == max(1, d0(val_old)) - 1` and `maxSum` soundly decrements by 1!
        for (let ci = 0; ci < next.affineCaps.length; ci++) {
          const cap = next.affineCaps[ci]!;
          if (
            cap.kind === "digits" &&
            cap.valReg === flags.reg &&
            cap.awaitingNonZero &&
            !cap.valClobbered &&
            cap.valId !== 0 &&
            held.ratioId === cap.valId &&
            cap.maxSum >= 1
          ) {
            next.affineCaps[ci] = { ...cap, maxSum: cap.maxSum - 1, awaitingNonZero: false };
          }
        }
        if (held.relReg !== null && held.relMaxOff !== null) {
          const pIdx = gprIdx(arch, held.relReg);
          if (pIdx >= 0 && nextLo - held.relMaxOff > (next.paramMin[pIdx] as number)) {
            next.paramMin[pIdx] = nextLo - held.relMaxOff;
          }
        }
        // If this register was loaded from a 4-byte guard stack slot `fromStackDisp`, instantiate
        // every conditional stack slot fact guarded by `slot[fromStackDisp] != 0`!
        if (held.fromStackDisp !== null && flags.width === 32) {
          for (const cs of next.condSlots) {
            if (cs.guardDisp === held.fromStackDisp) {
              const tEnd = cs.targetDisp + cs.width;
              const overlapKeys: number[] = [];
              for (const [k, sl] of next.stackSlots.entries()) {
                if (k < tEnd && k + sl.width > cs.targetDisp) overlapKeys.push(k);
              }
              for (const k of overlapKeys) next.stackSlots.delete(k);
              next.stackSlots.set(cs.targetDisp, { width: cs.width, val: copyRegVal(cs.val) });
            }
          }
        }
      }
    }
    return next;
  }

  // cmp lhs, rhs (register, immediate, or spilled stack slot)
  if (flags.lhsSub === "high8" || flags.rhsSub === "high8") return next;
  const lIdx = gprIdx(arch, flags.lhsReg);
  if (lIdx < 0) return next;
  const lRaw = next.regs[lIdx] as CatRegVal;
  if (lRaw.tag !== "int") return next;
  const wMax = flags.width === 64 ? UNBOUNDED_HI : widthMax(flags.width);
  if (lRaw.hi > wMax) {
    // For a non-negative remainder `R = val - 10 * q >= 0`, `(R mod 2^32) >= imm` still proves `R >= imm`!
    if (
      lRaw.rem10Of !== null &&
      lRaw.lo >= 0 &&
      flags.rhsImm !== null &&
      flags.rhsImm >= 0 &&
      flags.rhsImm <= wMax &&
      (cc === "ae" || cc === "nb" || cc === "nc" || cc === "a" || cc === "nbe")
    ) {
      const minVal = cc === "a" || cc === "nbe" ? flags.rhsImm + 1 : flags.rhsImm;
      if (minVal > lRaw.lo) {
        const copy = copyRegVal(lRaw) as IntRegVal;
        copy.lo = minVal;
        next.regs[lIdx] = copy;
      }
    }
    return next;
  }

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
  } else if (flags.rhsSlotVal !== null) {
    if (flags.rhsSlotVal.hi > wMax) return next;
    rRaw = flags.rhsSlotVal;
    rLo = flags.rhsSlotVal.lo;
    rHi = flags.rhsSlotVal.hi;
  } else if (flags.rhsImm !== null && flags.rhsImm <= wMax) {
    rLo = flags.rhsImm;
    rHi = flags.rhsImm;
  } else {
    return next;
  }

  if (cc === "ns" && flags.rhsImm === 0 && flags.width !== 64) {
    if (lRaw.lo < 0) return next;
    const nextHi = Math.min(lRaw.hi, signMax(flags.width));
    if (lRaw.lo > nextHi) return null;
    const copy = copyRegVal(lRaw) as IntRegVal;
    copy.hi = nextHi;
    next.regs[lIdx] = copy;
    return next;
  }

  // Signed comparisons when operands fit inside signed range [-2^(w-1), 2^(w-1)-1],
  // or unsigned comparisons when non-negative. `lt`/`gt` are the AArch64 spellings of the
  // AT&T `l`/`g` conditions, and `lo`/`hs`/`ls`/`hi` are its unsigned ones.
  let cond = cc;
  const isSignedCond =
    cond === "l" || cond === "nge" || cond === "ge" || cond === "nl" ||
    cond === "le" || cond === "ng" || cond === "g" || cond === "nle" ||
    cond === "lt" || cond === "gt";
  if (isSignedCond) {
    const sMax = signMax(flags.width);
    const sMin = flags.width === 64 ? -0x80000000 : -(sMax + 1);
    if (
      lRaw.hi >= UNBOUNDED_HI ||
      rHi >= UNBOUNDED_HI ||
      lRaw.hi > sMax ||
      rHi > sMax ||
      lRaw.lo < sMin ||
      rLo < sMin
    ) {
      return next;
    }
    if (cond === "l" || cond === "nge" || cond === "lt") cond = "b";
    else if (cond === "ge" || cond === "nl") cond = "ae";
    else if (cond === "le" || cond === "ng") cond = "be";
    else cond = "a";
  } else if (lRaw.lo < 0 || rLo < 0) {
    return next;
  }
  if (cond === "c" || cond === "nae" || cond === "lo") cond = "b";
  if (cond === "nb" || cond === "nc" || cond === "hs") cond = "ae";
  if (cond === "na" || cond === "ls") cond = "be";
  if (cond === "nbe" || cond === "hi") cond = "a";

  const updateL = (
    lo: number,
    hi: number,
    relReg: string | null,
    relMaxOff: number | null,
    symMax: Poly | null = lRaw.symMax,
    symExact: Poly | null = lRaw.symExact,
  ): boolean => {
    let nLo = Math.max(lRaw.lo, lo);
    let nHi = Math.min(lRaw.hi, hi);
    if (lRaw.align > 1 && nLo >= 0) {
      if (isFiniteHi(nHi)) {
        nLo = Math.ceil(nLo / lRaw.align) * lRaw.align;
        nHi = Math.floor(nHi / lRaw.align) * lRaw.align;
      } else if (nLo < MAX_FINITE_LO) {
        const aligned = Math.ceil(nLo / lRaw.align) * lRaw.align;
        nLo = aligned < UNBOUNDED_HI ? aligned : MAX_FINITE_LO;
      }
    }
    if (isFiniteHi(nHi)) {
      if (nLo > nHi) return false;
    } else if (nLo >= UNBOUNDED_HI) {
      nLo = MAX_FINITE_LO;
    }
    // Keep a register's exact symbolic identity (e.g. `rdx`) when the new bound is only a looser
    // constant (`4096`), but accept a tighter symbolic bound (e.g. `2 * r9 - 1` over `L159`).
    const symMaxIsConst = symMax !== null && polyConstValue(symMax) !== null;
    const symExactIsConst = symExact !== null && polyConstValue(symExact) !== null;
    const effSymMax =
      symExact !== null && (symMax === null || symMaxIsConst || (!hasLocalSymbol(symExact) && !symExactIsConst))
        ? symExact
        : symMax;
    const rebuilt = mkInt(nLo, nHi, relReg, relMaxOff, lRaw.align, lRaw.exactParam, symExact, effSymMax);
    rebuilt.pow2MaskOf = lRaw.pow2MaskOf;
    rebuilt.notPow2MaskOf = lRaw.notPow2MaskOf;
    rebuilt.ratioId = lRaw.ratioId;
    rebuilt.ratio = lRaw.ratio;
    rebuilt.geomShiftReg = lRaw.geomShiftReg;
    rebuilt.div10Of = lRaw.div10Of;
    rebuilt.mul5Of = lRaw.mul5Of;
    rebuilt.mul10Of = lRaw.mul10Of;
    rebuilt.rem10Of = lRaw.rem10Of;
    rebuilt.fromStackDisp = lRaw.fromStackDisp;
    next.regs[lIdx] = rebuilt;
    if (lRaw.fromStackDisp !== null) {
      const sl = next.stackSlots.get(lRaw.fromStackDisp);
      if (sl !== undefined && sl.val.tag === "int") {
        const sCopy = copyRegVal(sl.val) as IntRegVal;
        if (nLo > sCopy.lo) sCopy.lo = isFiniteHi(sCopy.hi) ? nLo : Math.min(nLo, MAX_FINITE_LO);
        if (nHi < sCopy.hi) sCopy.hi = nHi;
        if (!isFiniteHi(sCopy.hi) || sCopy.lo <= sCopy.hi) {
          next.stackSlots.set(lRaw.fromStackDisp, { width: sl.width, val: sCopy });
        }
      }
    }
    if (relReg === flags.lhsReg && relMaxOff === 0 && nLo > (next.paramMin[lIdx] as number)) {
      next.paramMin[lIdx] = nLo;
    }
    return true;
  };

  const rSymMax =
    rRaw !== null
      ? rRaw.symMax !== null && !hasLocalSymbol(rRaw.symMax) && polyConstValue(rRaw.symMax) === null
        ? rRaw.symMax
        : (rRaw.symExact ?? rRaw.symMax)
      : rHi < UNBOUNDED_HI
        ? polyConst(rHi)
        : null;
  const rSymExact = rRaw !== null ? rRaw.symExact : (rLo === rHi && rHi < UNBOUNDED_HI ? polyConst(rLo) : null);

  if (cond === "b") {
    const sharedAlign = rRaw !== null && lRaw.lo >= 0 && rLo >= 0 ? Math.min(lRaw.align, rRaw.align) : 1;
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
    let nextSymMax = lRaw.symMax;
    if (rSymMax !== null) {
      const minus = polyAddConst(rSymMax, -sharedAlign);
      if (minus !== null) nextSymMax = minus;
    }
    // Never subtract from the UNBOUNDED_HI sentinel: an unbounded RHS gives no finite upper bound!
    const nextUpper = hiSub(rHi, sharedAlign);
    if (!updateL(lRaw.lo, nextUpper, relReg, relMaxOff, nextSymMax)) return null;
    if (rIdx >= 0 && rRaw !== null) {
      let nrLo = Math.max(rRaw.lo, lRaw.lo + sharedAlign);
      if (isFiniteHi(rRaw.hi)) {
        if (nrLo > rRaw.hi) return null;
      } else if (nrLo >= UNBOUNDED_HI) {
        nrLo = MAX_FINITE_LO;
      }
      const rCopy = copyRegVal(rRaw) as IntRegVal;
      rCopy.lo = nrLo;
      next.regs[rIdx] = rCopy;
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
    // If lhs already has an exact symbolic identity (e.g. `L40`) and rhs is a single variable (`r9`),
    // keep `L40` as its `symMax` and record `rhs - lhs >= 0` in `next.ineqs`; if rhs is a compound
    // bound like `r9 - L309`, adopt `rSymMax` so later additions cancel `-L309`!
    const rIsSingleVar = rSymMax !== null && rSymMax.length === 1 && rSymMax[0]!.coeff === 1 && rSymMax[0]!.vars.length === 1;
    const nextSymMax = lRaw.symExact !== null && rIsSingleVar ? lRaw.symExact : (rSymMax ?? lRaw.symMax);
    if (!updateL(lRaw.lo, rHi, relReg, relMaxOff, nextSymMax)) return null;
    // Symmetrically refine RHS lower bound `rhs >= lhs.lo` (crucial for converging loops `cmp r8d, r9d; jg` when `r9d` can decrement to `-1`).
    if (rIdx >= 0 && rRaw !== null && lRaw.lo > rRaw.lo) {
      let nrLo = lRaw.lo;
      if (isFiniteHi(rRaw.hi)) {
        if (nrLo > rRaw.hi) return null;
      } else if (nrLo >= UNBOUNDED_HI) {
        nrLo = MAX_FINITE_LO;
      }
      const rCopy = copyRegVal(rRaw) as IntRegVal;
      rCopy.lo = nrLo;
      next.regs[rIdx] = rCopy;
      if (rRaw.relReg === flags.rhsReg && rRaw.relMaxOff === 0 && nrLo > (next.paramMin[rIdx] as number)) {
        next.paramMin[rIdx] = nrLo;
      }
    }
    // Record polynomial inequality `rhs - lhs >= 0` when both sides have exact polynomials
    // (e.g. `w * h <= n_pixels` in `img/denoise_atrous`).
    if (lRaw.symExact !== null && rSymExact !== null) {
      const diff = polySub(rSymExact, lRaw.symExact);
      if (diff !== null && diff.length > 0) {
        let dup = false;
        for (const iq of next.ineqs) {
          if (polyEqual(iq.diff, diff)) {
            dup = true;
            break;
          }
        }
        if (!dup && next.ineqs.length < 8) {
          next.ineqs.push({ diff });
        }
      }
    }
  } else if (cond === "ae") {
    if (!updateL(rLo, lRaw.hi, lRaw.relReg, lRaw.relMaxOff)) return null;
    // If lhs was bounded `<= rhs` (e.g. loop counter stepping +1 from 0 to rhs) and now `lhs >= rhs`,
    // then `lhs == rhs`!
    const nextL = next.regs[lIdx] as CatRegVal;
    if (nextL.tag === "int" && rSymExact !== null && lRaw.symMax !== null && polyEqual(lRaw.symMax, rSymExact)) {
      nextL.symExact = rSymExact;
    }
  } else if (cond === "a") {
    if (!updateL(rLo + 1, lRaw.hi, lRaw.relReg, lRaw.relMaxOff)) return null;
  } else if (cond === "e") {
    if (!updateL(rLo, rHi, lRaw.relReg, lRaw.relMaxOff, rSymMax ?? lRaw.symMax, rSymExact ?? lRaw.symExact)) return null;
    if (rIdx >= 0 && rRaw !== null && flags.rhsReg !== null) {
      if (lRaw.exactParam === flags.lhsReg && rRaw.exactParam === flags.rhsReg) {
        next.paramEq[lIdx] = flags.rhsReg;
        next.paramEq[rIdx] = flags.lhsReg;
      }
    }
  } else if (cond === "ne") {
    if (rLo === 0 && rHi === 0) {
      if (!updateL(1, lRaw.hi, lRaw.relReg, lRaw.relMaxOff)) return null;
    } else if (rLo === rHi && rHi < UNBOUNDED_HI) {
      // Exact endpoint exclusion: `x != lo => x >= lo + 1`, `x != hi => x <= hi - 1`.
      let nLo = lRaw.lo;
      let nHi = lRaw.hi;
      if (rLo === nLo) nLo += 1;
      if (rHi === nHi && nHi < UNBOUNDED_HI) nHi -= 1;
      if (!updateL(nLo, nHi, lRaw.relReg, lRaw.relMaxOff)) return null;
    } else if (rRaw !== null && rRaw.exactParam !== null && lRaw.relReg === rRaw.exactParam && lRaw.relMaxOff === 0) {
      const neHi = hiSub(rHi, 1);
      if (!updateL(lRaw.lo, neHi, lRaw.relReg, -1)) return null;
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
  aux: VerifyAux | null = null,
  insnIdx: number = -1,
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
      const refined = refineCatalogBranch(arch, synthetic, testsZero ? "e" : "ne", aux, insnIdx);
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
  return refineCatalogBranch(arch, state, taken ? insn.condition : negateCondition(insn.condition), aux, insnIdx);
}

function writeStackSlot(state: CatState, disp: number, width: number, val: CatRegVal): void {
  const end = disp + width;
  // Invalidate any overlapping existing stack slots.
  const toDelete: number[] = [];
  for (const [k, slot] of state.stackSlots.entries()) {
    if (k < end && k + slot.width > disp) {
      toDelete.push(k);
    }
  }
  for (const k of toDelete) {
    state.stackSlots.delete(k);
  }
  // If writing a proven non-zero integer to a slot, snapshot currently live stack slots as
  // conditional facts guarded by `slot[disp] != 0`.
  const isNonZeroGuard = val.tag === "int" && val.lo >= 1;
  // Drop any existing conditional slot whose target or guard overlaps this write.
  const keptCond: CondSlotFact[] = [];
  for (const cs of state.condSlots) {
    const overlapTarget = cs.targetDisp < end && cs.targetDisp + cs.width > disp;
    const overlapGuard = cs.guardDisp < end && cs.guardDisp + 4 > disp;
    if (!overlapTarget && !overlapGuard) {
      keptCond.push(cs);
    }
  }
  if (isNonZeroGuard && width === 4) {
    for (const [k, slot] of state.stackSlots.entries()) {
      if (k !== disp && slot.val.tag === "int" && keptCond.length < 16) {
        keptCond.push({ guardDisp: disp, targetDisp: k, width: slot.width, val: copyRegVal(slot.val) });
      }
    }
  }
  state.condSlots = keptCond;
  for (let i = 0; i < state.regs.length; i++) {
    const rv = state.regs[i] as CatRegVal;
    if (rv.tag === "int" && rv.fromStackDisp !== null && rv.fromStackDisp < end && rv.fromStackDisp + 8 > disp) {
      rv.fromStackDisp = null;
    }
  }
  const stored = copyRegVal(val);
  if (stored.tag === "int") stored.fromStackDisp = null;
  state.stackSlots.set(disp, { width, val: stored });
}

function invalidateStackSlotsOverlap(state: CatState, disp: number, width: number): void {
  const end = disp + width;
  const toDelete: number[] = [];
  for (const [k, slot] of state.stackSlots.entries()) {
    if (k < end && k + slot.width > disp) toDelete.push(k);
  }
  for (const k of toDelete) state.stackSlots.delete(k);
  const keptCond: CondSlotFact[] = [];
  for (const cs of state.condSlots) {
    const overlapTarget = cs.targetDisp < end && cs.targetDisp + cs.width > disp;
    const overlapGuard = cs.guardDisp < end && cs.guardDisp + 4 > disp;
    if (!overlapTarget && !overlapGuard) keptCond.push(cs);
  }
  state.condSlots = keptCond;
  for (let i = 0; i < state.regs.length; i++) {
    const rv = state.regs[i] as CatRegVal;
    if (rv.tag === "int" && rv.fromStackDisp !== null && rv.fromStackDisp < end && rv.fromStackDisp + 8 > disp) {
      rv.fromStackDisp = null;
    }
  }
}

function updateAffineCapsOnStep(
  arch: ArchDescriptor,
  state: CatState,
  next: CatState,
  insn: DecodedInsn,
): void {
  const fullOrLow32 = insn.dstSubReg === null || insn.dstSubReg === "full64" || insn.dstSubReg === "low32";
  const exactIntStep = (targetReg: string, delta: number): boolean => {
    const tIdx = gprIdx(arch, targetReg);
    if (tIdx < 0) return false;
    const pre = state.regs[tIdx] as CatRegVal;
    const post = next.regs[tIdx] as CatRegVal;
    return (
      pre.tag === "int" &&
      post.tag === "int" &&
      pre.lo >= 0 &&
      post.lo >= 0 &&
      isFiniteHi(pre.hi) &&
      isFiniteHi(post.hi) &&
      post.lo - pre.lo === delta &&
      post.hi - pre.hi === delta
    );
  };
  const kept: AffineCap[] = [];
  for (const cap of next.affineCaps) {
    if (cap.kind === "linear") {
      let mentionsA = false;
      let mentionsB = false;
      for (const w of insn.writesRegs) {
        const wn = archNormalizeReg(arch, w);
        if (wn === cap.regA) mentionsA = true;
        if (wn === cap.regB) mentionsB = true;
      }
      if (!mentionsA && !mentionsB) {
        kept.push(cap);
        continue;
      }
      if (mentionsA && mentionsB) continue;
      const target = mentionsA ? cap.regA : cap.regB;
      const coeff = mentionsA ? cap.coeffA : cap.coeffB;
      let delta: number | null = null;
      if (fullOrLow32 && insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === target) {
        if (insn.opName === "inc") delta = 1;
        else if (insn.opName === "dec") delta = -1;
        else if (insn.opName === "add" && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null) delta = insn.immediate;
        else if (insn.opName === "sub" && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null) delta = -insn.immediate;
      }
      if (delta !== null && exactIntStep(target, delta)) {
        const nextMax = cap.maxSum + coeff * delta;
        if (nextMax >= 0 && nextMax <= 4096) {
          kept.push({ ...cap, maxSum: nextMax });
        }
      } else if (
        delta !== null &&
        delta < 0 &&
        next.flags !== null &&
        next.flags.kind === "subImm" &&
        next.flags.reg === target &&
        next.flags.imm === -delta &&
        next.flags.nonNegHi !== null
      ) {
        const tIdx = gprIdx(arch, target);
        const pre = tIdx >= 0 ? (state.regs[tIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (pre.tag === "int" && pre.lo >= 0 && isFiniteHi(pre.hi) && pre.hi <= signMax(next.flags.width)) {
          const pending = next.flags.pendingLinear !== undefined ? next.flags.pendingLinear.slice() : [];
          pending.push({
            regA: cap.regA,
            coeffA: cap.coeffA,
            regB: cap.regB,
            coeffB: cap.coeffB,
            preMaxSum: cap.maxSum,
            target,
            coeff,
          });
          next.flags = { ...next.flags, pendingLinear: pending };
        }
      }
    } else if (cap.kind === "linearLo") {
      let mentionsA = false;
      let mentionsB = false;
      for (const w of insn.writesRegs) {
        const wn = archNormalizeReg(arch, w);
        if (wn === cap.regA) mentionsA = true;
        if (wn === cap.regB) mentionsB = true;
      }
      if (!mentionsA && !mentionsB) {
        kept.push(cap);
        continue;
      }
      if (mentionsA && mentionsB) continue;
      const target = mentionsA ? cap.regA : cap.regB;
      const coeff = mentionsA ? cap.coeffA : cap.coeffB;
      let delta: number | null = null;
      if (fullOrLow32 && insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === target) {
        if (insn.opName === "inc") delta = 1;
        else if (insn.opName === "dec") delta = -1;
        else if (insn.opName === "add" && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null) delta = insn.immediate;
        else if (insn.opName === "sub" && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null) delta = -insn.immediate;
      }
      if (delta !== null && exactIntStep(target, delta)) {
        const nextMin = cap.minSum + coeff * delta;
        if (nextMin >= -4096 && nextMin <= 4096) {
          kept.push({ ...cap, minSum: nextMin });
        }
      }
    } else if (cap.kind === "digits") {
      let writesCount = false;
      let writesVal = false;
      let writesOuter = false;
      for (const w of insn.writesRegs) {
        const wn = archNormalizeReg(arch, w);
        if (wn === cap.countReg) writesCount = true;
        if (wn === cap.valReg) writesVal = true;
        if (cap.outerReg !== null && wn === cap.outerReg) writesOuter = true;
      }
      if (writesOuter) continue;
      if (!writesCount && !writesVal) {
        kept.push(cap);
        continue;
      }
      if (writesCount && !writesVal) {
        let delta: number | null = null;
        if (fullOrLow32 && insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === cap.countReg) {
          if (insn.opName === "inc") delta = 1;
          else if (insn.opName === "add" && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null && insn.immediate >= 0) {
            delta = insn.immediate;
          }
        }
        if (delta !== null && exactIntStep(cap.countReg, delta) && cap.maxSum + delta <= 64) {
          kept.push({ ...cap, maxSum: cap.maxSum + delta });
        }
      } else if (writesVal && !writesCount) {
        // Check `mov valReg, divReg` where `divReg` is proven `<= floor(valReg / 10)`.
        // Only decrement `maxSum` immediately if `divReg >= 1` is already proven; otherwise
        // mark `awaitingNonZero: true` so `maxSum` decrements only once `valReg != 0` is confirmed!
        if (fullOrLow32 && insn.opName === "mov" && insn.srcReg !== null && insn.memAccess.length === 0) {
          const oldValIdx = gprIdx(arch, cap.valReg);
          const srcIdx = gprIdx(arch, archNormalizeReg(arch, insn.srcReg));
          const srcVal = srcIdx >= 0 ? (state.regs[srcIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
          const targetId = cap.valId;
          if (
            !cap.awaitingNonZero &&
            targetId !== 0 &&
            srcVal.tag === "int" &&
            srcVal.lo >= 0 &&
            srcVal.div10Of === targetId &&
            cap.maxSum >= 1
          ) {
            const newId = 0x40000 + oldValIdx;
            clearRatioIdRefs(next, targetId);
            if (newId !== targetId) clearRatioIdRefs(next, newId);
            const postDst = next.regs[oldValIdx] as CatRegVal;
            if (postDst.tag === "int") postDst.ratioId = newId;
            if (srcVal.lo >= 1) {
              kept.push({ ...cap, valId: newId, maxSum: cap.maxSum - 1, awaitingNonZero: false, valClobbered: false });
            } else {
              kept.push({ ...cap, valId: newId, awaitingNonZero: true, valClobbered: false });
            }
          }
        } else if (!cap.awaitingNonZero) {
          // If `valReg` is temporarily clobbered (e.g. `sub r8d, r10d; add r8d, 48` for ASCII digit)
          // while another register STILL holds `div10Of === cap.valId`, retain the cap marked `valClobbered: true`
          // so only a matching `mov valReg, divReg` can restore it.
          let hasDivLive = false;
          if (cap.valId !== 0) {
            for (let ri = 0; ri < 16; ri++) {
              const rv = next.regs[ri] as CatRegVal;
              if (rv.tag === "int" && rv.div10Of === cap.valId) {
                hasDivLive = true;
                break;
              }
            }
          }
          if (hasDivLive) {
            kept.push({ ...cap, valClobbered: true });
          }
        }
      }
    }
  }
  next.affineCaps = kept;
}

function addAffineCap(state: CatState, cap: AffineCap): void {
  for (let i = 0; i < state.affineCaps.length; i++) {
    const cur = state.affineCaps[i]!;
    if (cur.kind === cap.kind) {
      if (
        cur.kind === "linear" &&
        cap.kind === "linear" &&
        cur.regA === cap.regA &&
        cur.coeffA === cap.coeffA &&
        cur.regB === cap.regB &&
        cur.coeffB === cap.coeffB
      ) {
        if (cap.maxSum < cur.maxSum) state.affineCaps[i] = cap;
        return;
      }
      if (
        cur.kind === "linearLo" &&
        cap.kind === "linearLo" &&
        cur.regA === cap.regA &&
        cur.coeffA === cap.coeffA &&
        cur.regB === cap.regB &&
        cur.coeffB === cap.coeffB
      ) {
        if (cap.minSum > cur.minSum) state.affineCaps[i] = cap;
        return;
      }
      if (
        cur.kind === "digits" &&
        cap.kind === "digits" &&
        cur.countReg === cap.countReg &&
        cur.valReg === cap.valReg &&
        cur.outerReg === cap.outerReg &&
        cur.outerCoeff === cap.outerCoeff &&
        cur.awaitingNonZero === cap.awaitingNonZero &&
        cur.valClobbered === cap.valClobbered
      ) {
        if (cap.maxSum < cur.maxSum) state.affineCaps[i] = cap;
        return;
      }
    }
  }
  if (state.affineCaps.length < 12) {
    state.affineCaps.push(cap);
  }
}

function checkCatMemAlignment(
  insn: DecodedInsn,
  state: CatState,
  arch: ArchDescriptor,
  aux: VerifyAux,
): { code: string; message: string } | null {
  if (insn.opClass === "lea" || insn.opClass === "push" || insn.opClass === "pop") {
    return null;
  }
  for (const access of insn.memAccess) {
    if (!isValidRequiredAlign(access.requiredAlign)) {
      return {
        code: "decoder-missing-align",
        message: `decoded memory access at offset ${String(insn.offset)} is missing valid requiredAlign metadata`,
      };
    }
    const req = access.requiredAlign;
    if (req <= 1) {
      continue;
    }
    if (access.ripRelative) {
      const roCtx = aux.rodataCtx ?? null;
      if (roCtx === null) {
        return {
          code: "unaligned-memory-access",
          message: `aligned ${String(req)}-byte access without base pointer has no proven alignment`,
        };
      }
      const targetRel = insn.opClass === "ldr_lit" ? access.disp : insn.offset + insn.length + access.disp;
      const eff = gcdAlign(clampAlign(roCtx.align), targetRel - roCtx.rodataBase);
      if (eff < req) {
        return {
          code: "unaligned-memory-access",
          message:
            `RIP-relative access at offset ${String(targetRel - roCtx.rodataBase)} into sealed rodata ` +
            `(align ${String(roCtx.align)}) proves ${String(eff)}-byte alignment, below required ${String(req)} bytes`,
        };
      }
      continue;
    }
    if (access.base === null) {
      return {
        code: "unaligned-memory-access",
        message: `aligned ${String(req)}-byte access without base pointer has no proven alignment`,
      };
    }
    if (archNormalizeReg(arch, access.base) === arch.stackReg) {
      const preAlloc =
        arch.id === "linux-aarch64" &&
        insn.writeback === "pre" &&
        insn.stackDelta < 0 &&
        (-insn.stackDelta) % 16 === 0
          ? -insn.stackDelta
          : 0;
      const rspOffset = state.frameBytes + preAlloc + state.pushed.length * 8;
      const effDisp = access.disp + preAlloc;
      const eff = stackAccessAlign(state.entryStackResidue, rspOffset, effDisp);
      if (eff < req) {
        return {
          code: "unaligned-memory-access",
          message:
            `stack access [${arch.stackReg}${access.disp >= 0 ? "+" : ""}${String(access.disp)}] under entry residue ` +
            `${state.entryStackResidue} and rspOffset ${String(rspOffset)} proves ${String(eff)}-byte alignment, ` +
            `below required ${String(req)} bytes`,
        };
      }
      continue;
    }
    const baseIdx = gprIdx(arch, access.base);
    const baseVal = baseIdx >= 0 ? (state.regs[baseIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    if (baseVal.tag !== "ptr" || baseVal.nullable) {
      return {
        code: "unaligned-memory-access",
        message: `aligned ${String(req)}-byte access through ${access.base} has no proven pointer alignment`,
      };
    }
    let idxAlign = 0;
    if (access.index !== null) {
      const iIdx = gprIdx(arch, access.index);
      const rawIdx = iIdx >= 0 ? (state.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
      idxAlign = rawIdx.tag === "int" ? rawIdx.align : 1;
    }
    const eff = effectiveMemAlign(
      baseVal.baseAlign,
      baseVal.offAlign,
      MAX_ALIGN,
      baseVal.absAlign,
      idxAlign,
      access.scale,
      access.disp,
    );
    if (eff < req) {
      return {
        code: "unaligned-memory-access",
        message:
          `memory access through ${access.base} proves ${String(eff)}-byte alignment ` +
          `(baseAlign=${String(baseVal.baseAlign)}, offAlign=${String(baseVal.offAlign)}, absAlign=${String(baseVal.absAlign)}), ` +
          `below required ${String(req)} bytes`,
      };
    }
  }
  return null;
}

function stepCatalogInsn(
  state: CatState,
  insn: DecodedInsn,
  contract: RoutineContract,
  maxStack: number,
  arch: ArchDescriptor,
  aux: VerifyAux,
  insnIdx: number = -1,
  checkMemAndRet: boolean = true,
): { ok: true; state: CatState } | { ok: false; code: string; message: string } {
  if (checkMemAndRet) {
    const alignErr = checkCatMemAlignment(insn, state, arch, aux);
    if (alignErr !== null && alignErr.code === "decoder-missing-align") {
      return { ok: false, code: alignErr.code, message: alignErr.message };
    }
    const memErr = checkMemAccesses(insn, state, arch, aux);
    if (memErr !== null) {
      return { ok: false, code: "illegal-memory-access", message: memErr };
    }
    if (alignErr !== null) {
      return { ok: false, code: alignErr.code, message: alignErr.message };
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
    const shiftedPush = new Map<number, StackSlotVal>();
    for (const [d, s] of next.stackSlots.entries()) shiftedPush.set(d + arch.slotBytes, s);
    next.stackSlots = shiftedPush;
    invalidateStackSlotsOverlap(next, 0, arch.slotBytes);
    next.condSlots = [];
    for (let ri = 0; ri < next.regs.length; ri++) {
      const rv = next.regs[ri] as CatRegVal;
      if (rv.tag === "int" && rv.fromStackDisp !== null) rv.fromStackDisp = null;
    }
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
    const popped = copyRegVal(top.val);
    if (popped.tag === "int") popped.fromStackDisp = null;
    next.regs[idx] = popped;
    const shiftedPop = new Map<number, StackSlotVal>();
    for (const [d, s] of next.stackSlots.entries()) {
      const nd = d - arch.slotBytes;
      if (nd >= -arch.redZoneBytes) shiftedPop.set(nd, s);
    }
    next.stackSlots = shiftedPop;
    next.condSlots = [];
    for (let ri = 0; ri < next.regs.length; ri++) {
      const rv = next.regs[ri] as CatRegVal;
      if (rv.tag === "int" && rv.fromStackDisp !== null) rv.fromStackDisp = null;
    }
    invalidateFlagsOnRegWrite(arch, next, reg);
    clearZeroScanFactsForReg(next, reg);
    purgeSymVars(next, "R_" + reg + "_", true);
    clearCandPow2(next, reg);
    clearRatioIdRefs(next, 0x40000 + idx);
    clearGeomShiftReg(next, reg, false);
    const keptCaps: AffineCap[] = [];
    for (const cap of next.affineCaps) {
      if (cap.kind === "linear" || cap.kind === "linearLo") {
        if (cap.regA !== reg && cap.regB !== reg) keptCaps.push(cap);
      } else {
        if (cap.countReg !== reg && cap.valReg !== reg && cap.outerReg !== reg) keptCaps.push(cap);
      }
    }
    next.affineCaps = keptCaps;
    const poppedList = [reg];
    for (let ri = 0; ri < next.regs.length; ri++) {
      const rv = next.regs[ri] as CatRegVal;
      const cleaned = dropPtrWalksForRegs(rv, poppedList);
      if (cleaned !== rv) next.regs[ri] = cleaned;
    }
    dropNonRegPtrWalks(next, poppedList);
    return { ok: true, state: next };
  }

  // Stack pointer adjustments: constant sub/add on the 64-bit stack register, or AArch64
  // pre/post-index stack-pair/single load/store (`stp`/`ldp`/`str`/`ldr` with `[sp, #-N]!` / `[sp], #N`).
  if (insn.writesRegs.indexOf(arch.stackReg) >= 0) {
    const isArm64 = arch.id === "linux-aarch64";
    const stepAlign = isArm64 ? 16 : arch.slotBytes;
    const namesStackPointer =
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === arch.stackReg &&
      (insn.dstSubReg === null || insn.dstSubReg === "full64");
    if (
      namesStackPointer &&
      insn.opClass === "alu" &&
      (insn.opName === "sub" || insn.opName === "add") &&
      (insn.srcReg === null || (isArm64 && archNormalizeReg(arch, insn.srcReg) === arch.stackReg)) &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      insn.immediate > 0 &&
      insn.immediate % stepAlign === 0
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
        const shifted = new Map<number, StackSlotVal>();
        for (const [d, s] of next.stackSlots.entries()) shifted.set(d + insn.immediate, s);
        next.stackSlots = shifted;
        for (let ri = 0; ri < next.regs.length; ri++) {
          const rv = next.regs[ri] as CatRegVal;
          if (rv.tag === "int" && rv.fromStackDisp !== null) rv.fromStackDisp = null;
        }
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
        const shifted = new Map<number, StackSlotVal>();
        for (const [d, s] of next.stackSlots.entries()) {
          if (d >= insn.immediate) shifted.set(d - insn.immediate, s);
        }
        next.stackSlots = shifted;
        next.condSlots = [];
        for (let ri = 0; ri < next.regs.length; ri++) {
          const rv = next.regs[ri] as CatRegVal;
          if (rv.tag === "int" && rv.fromStackDisp !== null) rv.fromStackDisp = null;
        }
        return { ok: true, state: next };
      }
    }

    // AArch64 stack writeback load/store (`stp`/`ldp`/`str`/`ldr`/`stur`/`ldur` on `sp`).
    if (
      isArm64 &&
      insn.memAccess.length > 0 &&
      insn.memAccess[0]!.base !== null &&
      archNormalizeReg(arch, insn.memAccess[0]!.base) === arch.stackReg &&
      insn.memAccess[0]!.index === null &&
      (insn.writeback === "pre" || insn.writeback === "post")
    ) {
      const wb = insn.writeback;
      const delta = insn.stackDelta;
      if (wb === "pre") {
        if (delta >= 0 || (-delta) % 16 !== 0) {
          return { ok: false, code: "stack-imbalance", message: `invalid AArch64 pre-index stack delta ${String(delta)} on ${insn.opName}` };
        }
        const alloc = -delta;
        const nextFrame = next.frameBytes + alloc;
        const used = next.pushed.length * arch.slotBytes + nextFrame;
        if (used > contract.abi.stack_bytes || used > maxStack) {
          return {
            ok: false,
            code: "stack-imbalance",
            message: `${insn.opName} pre-index allocates ${String(used)} B (limit ${String(Math.min(contract.abi.stack_bytes, maxStack))} B)`,
          };
        }
        next.frameBytes = nextFrame;
        const shifted = new Map<number, StackSlotVal>();
        for (const [d, s] of next.stackSlots.entries()) shifted.set(d + alloc, s);
        next.stackSlots = shifted;
      } else {
        if (delta <= 0 || delta % 16 !== 0 || next.frameBytes < delta) {
          return { ok: false, code: "stack-imbalance", message: `${insn.opName} post-index releases ${String(delta)} B from ${String(next.frameBytes)}-byte frame` };
        }
      }

      // Check clobbers for any non-sp registers written by a load (`ldp`/`ldr`).
      const wbCallerSaved = aux.intra?.callerSavedRegs ?? null;
      const clobErr = checkClobbers(insn, state, contract, arch, wbCallerSaved);
      if (clobErr !== null) {
        return { ok: false, code: "clobber-violation", message: clobErr };
      }

      const first = insn.memAccess[0]!;
      const dispShift = wb === "pre" ? -delta : 0;
      if (first.kind !== "read") {
        if (insn.opName === "stp" && insn.memAccess.length === 2 && insn.opClass === "mov") {
          const second = insn.memAccess[1]!;
          const v1: CatRegVal = insn.srcReg !== null ? readGprSub(arch, state, insn.srcReg, first.width === 4 ? "low32" : null) : { tag: "other" };
          const v2: CatRegVal = insn.srcReg2 !== null ? readGprSub(arch, state, insn.srcReg2, second.width === 4 ? "low32" : null) : { tag: "other" };
          writeStackSlot(next, first.disp + dispShift, first.width, v1);
          writeStackSlot(next, second.disp + dispShift, second.width, v2);
        } else if (insn.opClass === "mov" && insn.srcReg !== null) {
          const v: CatRegVal = readGprSub(arch, state, insn.srcReg, first.width === 4 ? "low32" : null);
          writeStackSlot(next, first.disp + dispShift, first.width, v);
        } else {
          for (const m of insn.memAccess) {
            invalidateStackSlotsOverlap(next, m.disp + dispShift, m.width);
          }
        }
      } else {
        const slotMap = wb === "pre" ? next.stackSlots : state.stackSlots;
        const readArmSlot = (disp: number, width: number): CatRegVal => {
          const sl = slotMap.get(disp);
          if (sl !== undefined && sl.width === width) return copyRegVal(sl.val);
          if (width === 1) return mkInt(0, 255);
          if (width === 2) return mkInt(0, 65535);
          if (width === 4) return mkInt(0, 0xffffffff);
          return { tag: "other" };
        };
        if (insn.opName === "ldp" && insn.memAccess.length === 2 && insn.opClass === "mov") {
          const second = insn.memAccess[1]!;
          const v1 = readArmSlot(first.disp + dispShift, first.width);
          const v2 = readArmSlot(second.disp + dispShift, second.width);
          if (insn.dstReg !== null) writeGpr(arch, next, insn.dstReg, first.width === 4 ? "low32" : null, v1);
          if (insn.srcReg2 !== null) writeGpr(arch, next, insn.srcReg2, second.width === 4 ? "low32" : null, v2);
        } else if (insn.dstReg !== null) {
          const v = insn.opClass === "mov" || insn.opClass === "movzx" ? readArmSlot(first.disp + dispShift, first.width) : ({ tag: "other" } as CatRegVal);
          writeGpr(arch, next, insn.dstReg, insn.dstSubReg, v);
        }
      }

      if (wb === "post") {
        next.frameBytes -= delta;
        const shifted = new Map<number, StackSlotVal>();
        for (const [d, s] of next.stackSlots.entries()) {
          if (d >= delta) shifted.set(d - delta, s);
        }
        next.stackSlots = shifted;
      }
      // Invalidate comparison/flag facts and any derived register relations for every register
      // written by a stack-writeback instruction (`stp`/`ldp`/`str`/`ldr`/`stur`/`ldur`),
      // including the writeback base (`sp`).
      const wbWrittenGprs: string[] = [];
      for (let wi = 0; wi < insn.writesRegs.length; wi++) {
        const wn = archNormalizeReg(arch, insn.writesRegs[wi]!);
        invalidateFlagsOnRegWrite(arch, next, wn);
        const xIdx = xmmIdx(arch, wn);
        if (xIdx >= 0) {
          next.xmmDefined[xIdx] = true;
          next.xmmBounds[xIdx] = null;
          continue;
        }
        const wIdx = gprIdx(arch, wn);
        if (wIdx >= 0) {
          wbWrittenGprs.push(wn);
          clearZeroScanFactsForReg(next, wn);
          purgeSymVars(next, "R_" + wn + "_", true);
          clearCandPow2(next, wn);
          clearRatioIdRefs(next, 0x40000 + wIdx);
          clearGeomShiftReg(next, wn, false);
        }
      }
      if (wbWrittenGprs.length > 0) {
        updateAffineCapsOnStep(arch, state, next, insn);
        for (let ri = 0; ri < next.regs.length; ri++) {
          const rv = next.regs[ri] as CatRegVal;
          const cleaned = dropPtrWalksForRegs(rv, wbWrittenGprs);
          if (cleaned !== rv) next.regs[ri] = cleaned;
        }
        dropNonRegPtrWalks(next, wbWrittenGprs);
      }
      next.condSlots = [];
      for (let ri = 0; ri < next.regs.length; ri++) {
        const rv = next.regs[ri] as CatRegVal;
        if (rv.tag === "int" && rv.fromStackDisp !== null) rv.fromStackDisp = null;
      }
      return { ok: true, state: next };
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
    if (aux.intra?.isHelper === true) {
      if (arch.id === "linux-aarch64") {
        const lrIdx = gprIdx(arch, "x30");
        const lrVal = next.regs[lrIdx] as CatRegVal;
        if (lrVal.tag !== "saved" || lrVal.origReg !== "$lr") {
          return {
            ok: false,
            code: "stack-imbalance",
            message: "internal helper did not restore return link register x30 before ret",
          };
        }
      }
      return { ok: true, state: next };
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
    // A callee-saved SIMD register cannot be shown restored here, because the catalog model
    // tracks no vector state, so a contract that lets the routine clobber one is refused at
    // the return even when the contract was built by hand instead of read from JSON.
    for (const savedSimd of arch.calleeSavedSimd) {
      if (contract.abi.clobbers.indexOf(savedSimd) >= 0) {
        return {
          ok: false,
          code: "clobber-violation",
          message: `callee-saved SIMD register ${savedSimd} is declared in abi.clobbers`,
        };
      }
    }
    if (checkMemAndRet) {
      const retErr = checkReturnPostconditions(arch, next, contract, aux);
      if (retErr !== null) {
        return { ok: false, code: retErr.code, message: retErr.message };
      }
    }
    return { ok: true, state: next };
  }

  if (insn.opClass === "call") {
    return stepCatalogCall(state, insn, contract, maxStack, arch, aux, checkMemAndRet);
  }

  const clobberErr = checkClobbers(insn, state, contract, arch, aux.intra?.callerSavedRegs ?? null);
  if (clobberErr !== null) {
    return { ok: false, code: "clobber-violation", message: clobberErr };
  }

  // Track any non-stack memory write as potentially modifying a writable `arena_v1` descriptor.
  for (const m of insn.memAccess) {
    if (m.kind !== "read" && (m.base === null || archNormalizeReg(arch, m.base) !== arch.stackReg)) {
      next.arenaDescWritten = true;
      break;
    }
  }

  // Record XMM definitions and clear stale float bounds for any written vector register
  // (modeled SSE float ops below read `state.xmmBounds` and write their fresh bound).
  for (const written of insn.writesRegs) {
    const xIdx = xmmIdx(arch, archNormalizeReg(arch, written));
    if (xIdx >= 0) {
      next.xmmDefined[xIdx] = true;
      next.xmmBounds[xIdx] = null;
    }
  }

  // Invalidate flags mentioning written registers before updating flags
  for (const written of insn.writesRegs) {
    invalidateFlagsOnRegWrite(arch, next, archNormalizeReg(arch, written));
  }

  // Bind certified PC-relative sealed rodata pointer definitions (`lea r, [rip+disp]` on x86-64,
  // `adr`/`adrp [+ add]` on AArch64) as read-only `$rodata` pointers with exact fixed span and offset.
  if (aux.roDataDefs !== undefined && aux.rodataCtx !== undefined && aux.rodataCtx !== null) {
    const roDef = aux.roDataDefs.get(insn.offset);
    if (roDef !== undefined && insn.dstReg !== null) {
      const roCtx = aux.rodataCtx;
      const roPtr: PtrRegVal = {
        tag: "ptr",
        paramReg: "$rodata",
        regions: ["rodata"],
        access: "read",
        fixedSpan: roCtx.bytes,
        spanParamReg: null,
        spanScale: 1,
        spanMin: roCtx.bytes,
        offLo: roDef.offset,
        offHi: roDef.offset,
        maxOffMinusSpan: roDef.offset - roCtx.bytes,
        nullable: false,
        walks: [],
        structType: null,
        spanPoly: polyConst(roCtx.bytes),
        offPoly: polyConst(roDef.offset),
        offMaxPoly: polyConst(roDef.offset),
        symWalks: [],
        symWalks2D: [],
        arenaStructParam: null,
        arenaCursorId: null,
        arenaAlignMask: null,
        arenaAlignOverflowOk: false,
        baseAlign: clampAlign(roCtx.align),
        offAlign: gcdAlign(MAX_ALIGN, roDef.offset),
        absAlign: roDef.align,
      };
      writeGpr(arch, next, insn.dstReg, null, roPtr);
      return { ok: true, state: next };
    }
  }
  if (aux.codeBaseLeaOffsets !== undefined && aux.codeBaseLeaOffsets.has(insn.offset) && insn.dstReg !== null) {
    writeGpr(arch, next, insn.dstReg, null, { tag: "other" });
    return { ok: true, state: next };
  }

  const finishFlags = (
    customFlag: CatFlagFact | null = null,
    skipGeomClearReg: string | null = null,
  ): void => {
    if (customFlag !== null) {
      next.flags = customFlag;
    } else if (insn.opName === "ucomiss") {
      next.flags = catFlagFactFor(arch, state, insn);
    } else if (insn.flagEffect === "clobber") {
      next.flags = null;
    } else if (insn.flagEffect === "cmp" || insn.flagEffect === "test" || insn.flagEffect === "zero_only") {
      next.flags = catFlagFactFor(arch, state, insn);
    } else if (insn.flagEffect !== "none") {
      next.flags = null;
    }
    updateAffineCapsOnStep(arch, state, next, insn);
    // Invalidate any symbolic `R_<reg>_*` variable, `cand:<reg>`, stale `ratioId`, `geomShiftReg`,
    // and non-register pointer walks whose backing register was written by this instruction.
    const writtenGprs: string[] = [];
    for (const written of insn.writesRegs) {
      const wn = archNormalizeReg(arch, written);
      const wIdx = gprIdx(arch, wn);
      if (wIdx >= 0) {
        writtenGprs.push(wn);
        clearZeroScanFactsForReg(next, wn);
        purgeSymVars(next, "R_" + wn + "_", true);
        clearCandPow2(next, wn);
        if (wn !== skipGeomClearReg) {
          clearGeomShiftReg(next, wn, false);
        }
      }
    }
    dropNonRegPtrWalks(next, writtenGprs);
    const fullOrLow32Step =
      insn.dstSubReg === null || insn.dstSubReg === "full64" || insn.dstSubReg === "low32";
    const exactPlusOneStep = (regName: string): boolean => {
      const rIdx = gprIdx(arch, regName);
      if (rIdx < 0) return false;
      const pre = state.regs[rIdx] as CatRegVal;
      const post = next.regs[rIdx] as CatRegVal;
      return (
        pre.tag === "int" &&
        post.tag === "int" &&
        pre.lo >= 0 &&
        post.lo >= 0 &&
        isFiniteHi(pre.hi) &&
        isFiniteHi(post.hi) &&
        post.lo - pre.lo === 1 &&
        post.hi - pre.hi === 1
      );
    };
    // Synchronize walking pointer invariants (`walks`, `symWalks`, `symWalks2D`) across written counters.
    for (let i = 0; i < next.regs.length; i++) {
      const rv = next.regs[i] as CatRegVal;
      if (rv.tag !== "ptr") continue;
      let changed = false;
      let keptWalks = rv.walks;
      if (rv.walks.length > 0) {
        keptWalks = [];
        for (const walk of rv.walks) {
          let written = false;
          for (const w of insn.writesRegs) {
            if (archNormalizeReg(arch, w) === walk.reg) {
              written = true;
              break;
            }
          }
          if (!written) {
            keptWalks.push(walk);
            continue;
          }
          changed = true;
          let step: number | null = null;
          if (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === walk.reg && (insn.dstSubReg === null || insn.dstSubReg === "full64" || insn.dstSubReg === "low32")) {
            const sameSrc = insn.srcReg === null || (archNormalizeReg(arch, insn.srcReg) === walk.reg && insn.srcReg2 === null);
            if (insn.opName === "inc") step = 1;
            else if (insn.opName === "dec") step = -1;
            else if ((insn.opName === "add" || insn.opName === "adds") && sameSrc && insn.memAccess.length === 0 && insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) step = insn.immediate;
            else if ((insn.opName === "sub" || insn.opName === "subs") && sameSrc && insn.memAccess.length === 0 && insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) step = -insn.immediate;
          }
          if (step !== null) {
            const wIdx = gprIdx(arch, walk.reg);
            const pre = state.regs[wIdx] as CatRegVal;
            const post = next.regs[wIdx] as CatRegVal;
            if (pre.tag === "int" && post.tag === "int" && post.lo - pre.lo === step && post.hi - pre.hi === step) {
              const nextSum = walk.sum + step * walk.scale;
              if (nextSum >= -4096 && nextSum <= 4096) {
                keptWalks.push({ reg: walk.reg, scale: walk.scale, sum: nextSum });
              }
            }
          }
        }
      }
      let keptSymWalks = rv.symWalks;
      let materializedOffPoly = rv.offPoly;
      let materializedOffMaxPoly = rv.offMaxPoly;
      if (rv.symWalks.length > 0) {
        keptSymWalks = [];
        for (const sw of rv.symWalks) {
          let written = false;
          for (const w of insn.writesRegs) {
            if (archNormalizeReg(arch, w) === sw.counterReg) {
              written = true;
              break;
            }
          }
          if (!written) {
            keptSymWalks.push(sw);
            continue;
          }
          changed = true;
          if (
            fullOrLow32Step &&
            insn.opName === "inc" &&
            insn.dstReg !== null &&
            archNormalizeReg(arch, insn.dstReg) === sw.counterReg &&
            exactPlusOneStep(sw.counterReg)
          ) {
            const nextInit = polySub(sw.initPoly, sw.stridePoly);
            if (nextInit !== null) {
              keptSymWalks.push({ counterReg: sw.counterReg, initPoly: nextInit, stridePoly: sw.stridePoly });
            }
          } else {
            // Before dropping a symbolic walk because its counter register is reused (e.g. `xor r15d, r15d`
            // after `r15 == rdx` in `write_png_stored`), materialize `offPoly = initPoly + counter * stridePoly`!
            const cIdx = gprIdx(arch, sw.counterReg);
            const preCounter = cIdx >= 0 ? (state.regs[cIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (preCounter.tag === "int" && preCounter.lo >= 0) {
              if (preCounter.symExact !== null) {
                const prod = polyMul(preCounter.symExact, sw.stridePoly);
                const mat = prod !== null ? polyAdd(sw.initPoly, prod) : null;
                if (mat !== null) {
                  materializedOffPoly = mat;
                  materializedOffMaxPoly = mat;
                }
              } else if (preCounter.symMax !== null) {
                const prod = polyMul(preCounter.symMax, sw.stridePoly);
                const mat = prod !== null ? polyAdd(sw.initPoly, prod) : null;
                if (mat !== null) {
                  materializedOffMaxPoly = mat;
                }
              }
            }
          }
        }
      }
      let keptSymWalks2D = rv.symWalks2D;
      if (rv.symWalks2D.length > 0) {
        keptSymWalks2D = [];
        for (const sw2 of rv.symWalks2D) {
          let writesOuter = false;
          let writesInner = false;
          for (const w of insn.writesRegs) {
            const wn = archNormalizeReg(arch, w);
            if (wn === sw2.outerReg) writesOuter = true;
            if (wn === sw2.innerReg) writesInner = true;
          }
          if (!writesOuter && !writesInner) {
            keptSymWalks2D.push(sw2);
            continue;
          }
          changed = true;
          if (writesInner && !writesOuter) {
            if (
              !sw2.awaitingInnerReset &&
              fullOrLow32Step &&
              insn.opName === "inc" &&
              insn.dstReg !== null &&
              archNormalizeReg(arch, insn.dstReg) === sw2.innerReg &&
              exactPlusOneStep(sw2.innerReg)
            ) {
              const nextInit = sw2.initConst - sw2.innerStride;
              if (nextInit >= -4096 && nextInit <= 4096) {
                keptSymWalks2D.push({ ...sw2, initConst: nextInit, awaitingInnerReset: false });
              }
            } else if (
              sw2.awaitingInnerReset &&
              insn.opName === "xor" &&
              insn.opWidth >= 32 &&
              insn.dstReg !== null &&
              insn.srcReg === insn.dstReg &&
              archNormalizeReg(arch, insn.dstReg) === sw2.innerReg
            ) {
              keptSymWalks2D.push({ ...sw2, awaitingInnerReset: false });
            }
          } else if (writesOuter && !writesInner) {
            const iIdx = gprIdx(arch, sw2.innerReg);
            const iv = iIdx >= 0 ? (state.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (
              !sw2.awaitingInnerReset &&
              fullOrLow32Step &&
              insn.opName === "inc" &&
              insn.dstReg !== null &&
              archNormalizeReg(arch, insn.dstReg) === sw2.outerReg &&
              exactPlusOneStep(sw2.outerReg) &&
              iv.tag === "int" &&
              iv.symExact !== null &&
              polyEqual(iv.symExact, sw2.outerStridePoly)
            ) {
              keptSymWalks2D.push({ ...sw2, awaitingInnerReset: true });
            }
          }
        }
      }
      if (changed) {
        next.regs[i] = {
          ...rv,
          offPoly: materializedOffPoly,
          offMaxPoly: materializedOffMaxPoly,
          walks: keptWalks,
          symWalks: keptSymWalks,
          symWalks2D: keptSymWalks2D,
        };
      }
    }
  };

  // Track writes to local stack frame `[rsp + disp]` (e.g. `mov [rsp+disp], reg/imm`, `inc [rsp+disp]`, `movss [rsp+disp], xmm`).
  const op = insn.opName;
  if (arch.id === "linux-x86_64" && insn.memAccess.length === 1) {
    const m = insn.memAccess[0]!;
    if (m.base !== null && archNormalizeReg(arch, m.base) === arch.stackReg && m.index === null && m.kind !== "read") {
      if (op === "mov" && insn.dstReg === null) {
        let storeVal: CatRegVal = { tag: "other" };
        if (insn.srcReg !== null) {
          storeVal = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
        } else if (insn.immediateU32 !== null) {
          storeVal = mkInt(insn.immediateU32, insn.immediateU32);
        } else if (insn.immediate !== null && insn.immediate >= -0x80000000 && insn.immediate <= MAX_TRACKED) {
          storeVal = mkInt(insn.immediate, insn.immediate);
        }
        writeStackSlot(next, m.disp, m.width, storeVal);
        finishFlags();
        return { ok: true, state: next };
      }
      if ((op === "inc" || op === "dec") && insn.dstReg === null) {
        const delta = op === "inc" ? 1 : -1;
        const curSlot = state.stackSlots.get(m.disp);
        if (curSlot !== undefined && curSlot.width === m.width && curSlot.val.tag === "int") {
          const dv = curSlot.val;
          const lo = dv.lo + delta;
          const hi = hiAdd(dv.hi, delta);
          if (lo >= 0 && isFiniteHi(hi) && hi <= widthMax(m.width * 8)) {
            writeStackSlot(next, m.disp, m.width, mkInt(lo, hi, dv.relReg, dv.relMaxOff !== null ? dv.relMaxOff + delta : null, Math.min(dv.align, 1)));
          } else {
            invalidateStackSlotsOverlap(next, m.disp, m.width);
          }
        } else {
          invalidateStackSlotsOverlap(next, m.disp, m.width);
        }
        finishFlags();
        return { ok: true, state: next };
      }
      // Any other stack write (e.g. movss/movups [rsp+disp], xmm) invalidates overlapping tracked slots.
      invalidateStackSlotsOverlap(next, m.disp, m.width);
    }
  }

  // Track AArch64 non-writeback stack spills/reloads (`str`/`stur`/`stp` and `ldr`/`ldur`/`ldp` on `[sp, #disp]`).
  if (
    arch.id === "linux-aarch64" &&
    insn.memAccess.length > 0 &&
    insn.memAccess[0]!.base !== null &&
    archNormalizeReg(arch, insn.memAccess[0]!.base) === arch.stackReg &&
    insn.memAccess[0]!.index === null
  ) {
    const first = insn.memAccess[0]!;
    if (first.kind !== "read") {
      if (op === "stp" && insn.memAccess.length === 2 && insn.opClass === "mov") {
        const second = insn.memAccess[1]!;
        const v1: CatRegVal = insn.srcReg !== null ? readGprSub(arch, state, insn.srcReg, first.width === 4 ? "low32" : null) : { tag: "other" };
        const v2: CatRegVal = insn.srcReg2 !== null ? readGprSub(arch, state, insn.srcReg2, second.width === 4 ? "low32" : null) : { tag: "other" };
        writeStackSlot(next, first.disp, first.width, v1);
        writeStackSlot(next, second.disp, second.width, v2);
        finishFlags();
        return { ok: true, state: next };
      }
      if ((op === "str" || op === "stur") && insn.opClass === "mov" && insn.srcReg !== null) {
        const v: CatRegVal = readGprSub(arch, state, insn.srcReg, first.width === 4 ? "low32" : null);
        writeStackSlot(next, first.disp, first.width, v);
        finishFlags();
        return { ok: true, state: next };
      }
      for (const m of insn.memAccess) {
        invalidateStackSlotsOverlap(next, m.disp, m.width);
      }
    } else {
      const readArmSlot = (disp: number, width: number): CatRegVal => {
        const sl = state.stackSlots.get(disp);
        if (sl !== undefined && sl.width === width) return copyRegVal(sl.val);
        if (width === 1) return mkInt(0, 255);
        if (width === 2) return mkInt(0, 65535);
        if (width === 4) return mkInt(0, 0xffffffff);
        return { tag: "other" };
      };
      if (op === "ldp" && insn.memAccess.length === 2 && insn.opClass === "mov") {
        const second = insn.memAccess[1]!;
        const v1 = readArmSlot(first.disp, first.width);
        const v2 = readArmSlot(second.disp, second.width);
        if (insn.dstReg !== null) writeGpr(arch, next, insn.dstReg, first.width === 4 ? "low32" : null, v1);
        if (insn.srcReg2 !== null) writeGpr(arch, next, insn.srcReg2, second.width === 4 ? "low32" : null, v2);
        finishFlags();
        return { ok: true, state: next };
      }
      if ((op === "ldr" || op === "ldur") && (insn.opClass === "mov" || insn.opClass === "movzx") && insn.dstReg !== null) {
        const v = readArmSlot(first.disp, first.width);
        writeGpr(arch, next, insn.dstReg, insn.dstSubReg, v);
        finishFlags();
        return { ok: true, state: next };
      }
    }
  }

  // SSE scalar float tracking for `xorps`, `movaps`, `cvtsi2ss`, `maxss`, `minss`, `cvttss2si`, `ucomiss`.
  if (arch.id === "linux-x86_64" && (insn.opClass === "sse_bitwise" || insn.opClass === "sse_mov" || insn.opClass === "sse_cvt" || insn.opClass === "sse_arith" || insn.opClass === "sse_cmp")) {
    if (op === "xorps" && insn.dstReg !== null && insn.srcReg === insn.dstReg) {
      const dXmm = xmmIdx(arch, archNormalizeReg(arch, insn.dstReg));
      if (dXmm >= 0) {
        next.xmmBounds[dXmm] = { lo: 0, hi: 0, nonNan: true, symMax: polyConst(0) };
      }
      finishFlags();
      return { ok: true, state: next };
    }
    if (op === "movaps" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
      const dXmm = xmmIdx(arch, archNormalizeReg(arch, insn.dstReg));
      const sXmm = xmmIdx(arch, archNormalizeReg(arch, insn.srcReg));
      if (dXmm >= 0 && sXmm >= 0) {
        next.xmmBounds[dXmm] = copyXmmBound(state.xmmBounds[sXmm] ?? null);
      }
      finishFlags();
      return { ok: true, state: next };
    }
    if (op === "cvtsi2ss" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
      const dXmm = xmmIdx(arch, archNormalizeReg(arch, insn.dstReg));
      const sv = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
      if (dXmm >= 0) {
        if (sv.tag === "int" && sv.lo >= 0 && sv.hi <= 16777215) {
          next.xmmBounds[dXmm] = { lo: sv.lo, hi: sv.hi, nonNan: true, symMax: sv.symMax ?? sv.symExact };
        } else {
          next.xmmBounds[dXmm] = null;
        }
      }
      finishFlags();
      return { ok: true, state: next };
    }
    if (op === "maxss" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
      const dXmm = xmmIdx(arch, archNormalizeReg(arch, insn.dstReg));
      const sXmm = xmmIdx(arch, archNormalizeReg(arch, insn.srcReg));
      if (dXmm >= 0 && sXmm >= 0) {
        const db = state.xmmBounds[dXmm] ?? null;
        const sb = state.xmmBounds[sXmm] ?? null;
        // On x86, maxss(a, b) returns b if a is NaN or a <= b, else a.
        // So if b is non-NaN and a has a proven finite upper bound hi, result is non-NaN in [b.lo, max(a.hi, b.hi)]!
        if (sb !== null && sb.nonNan && db !== null && Number.isFinite(db.hi)) {
          next.xmmBounds[dXmm] = {
            lo: Math.max(sb.lo, db.nonNan ? db.lo : sb.lo),
            hi: Math.max(db.hi, sb.hi),
            nonNan: true,
            symMax: sb.hi <= 0 ? db.symMax : null,
          };
        } else {
          next.xmmBounds[dXmm] = null;
        }
      }
      finishFlags();
      return { ok: true, state: next };
    }
    if (op === "minss" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
      const dXmm = xmmIdx(arch, archNormalizeReg(arch, insn.dstReg));
      const sXmm = xmmIdx(arch, archNormalizeReg(arch, insn.srcReg));
      if (dXmm >= 0 && sXmm >= 0) {
        const db = state.xmmBounds[dXmm] ?? null;
        const sb = state.xmmBounds[sXmm] ?? null;
        // On x86, minss(a, b) returns b if either is NaN or b <= a, else a.
        // So if b is non-NaN and a is non-NaN with a.lo >= 0, result is non-NaN in [min(a.lo, b.lo), b.hi]!
        if (sb !== null && sb.nonNan && db !== null && db.nonNan && Number.isFinite(db.lo)) {
          next.xmmBounds[dXmm] = {
            lo: Math.min(db.lo, sb.lo),
            hi: Math.min(db.hi, sb.hi),
            nonNan: true,
            symMax: sb.symMax,
          };
        } else {
          next.xmmBounds[dXmm] = null;
        }
      }
      finishFlags();
      return { ok: true, state: next };
    }
    if (op === "cvttss2si" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
      const sXmm = xmmIdx(arch, archNormalizeReg(arch, insn.srcReg));
      const sb = sXmm >= 0 ? (state.xmmBounds[sXmm] ?? null) : null;
      let res: CatRegVal = insn.dstSubReg === "low32" ? mkInt(0, 0xffffffff) : { tag: "other" };
      if (sb !== null && sb.nonNan && sb.lo >= 0 && sb.hi <= 16777215) {
        res = mkInt(Math.floor(sb.lo), Math.floor(sb.hi), null, null, 1, null, null, sb.symMax);
      }
      writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
      finishFlags();
      return { ok: true, state: next };
    }
    if (op === "ucomiss") {
      finishFlags();
      return { ok: true, state: next };
    }
    // Any other SSE instruction writing an XMM clears its float bound.
    for (const written of insn.writesRegs) {
      const xIdx = xmmIdx(arch, archNormalizeReg(arch, written));
      if (xIdx >= 0) next.xmmBounds[xIdx] = null;
    }
  }

  // Abstract transfer for GPR instructions
  if (op === "mov" && insn.dstReg !== null) {
    let val: CatRegVal = { tag: "other" };
    if (insn.srcReg !== null) {
      val = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
      // Preserve ratioId / div10Of on full 64-bit or 32-bit copies.
      if (val.tag === "int") {
        const copy = copyRegVal(val) as IntRegVal;
        const dstIdx = gprIdx(arch, archNormalizeReg(arch, insn.dstReg));
        const srcIdx = gprIdx(arch, archNormalizeReg(arch, insn.srcReg));
        const srcId = 0x40000 + srcIdx;
        if (copy.ratioId === null) copy.ratioId = srcId;
        if (insn.opWidth === 64 && (copy.ratio === null || copy.ratio.num === copy.ratio.den)) {
          copy.ratio = makeRatio(srcId, 1, 1);
        }
        // When writing into `dst`, keep `dst`'s own deterministic `0x40000 + dstIdx` ratioId
        // (while clearing any stale `div10Of`/`ratio` references to `dst`'s old value across all stores!).
        if (dstIdx >= 0) {
          const dstId = 0x40000 + dstIdx;
          if (srcIdx !== dstIdx || val.ratioId === null) {
            clearRatioIdRefs(next, dstId);
          }
          copy.ratioId = dstId;
          if (copy.div10Of !== null) {
            if (copy.div10Of === dstId) {
              copy.div10Of = null;
            }
            copy.ratio = null;
            copy.geomShiftReg = null;
          }
        }
        val = copy;
      }
    } else if (insn.memAccess.length > 0) {
      const m = insn.memAccess[0]!;
      const baseNorm = m.base !== null ? archNormalizeReg(arch, m.base) : null;
      if (baseNorm === arch.stackReg && m.index === null) {
        const slot = state.stackSlots.get(m.disp);
        if (slot !== undefined && slot.width === m.width) {
          const loaded = copyRegVal(slot.val);
          if (loaded.tag === "int") loaded.fromStackDisp = m.width === 4 ? m.disp : null;
          val = loaded;
        } else {
          if (m.width === 1) val = mkInt(0, 255);
          else if (m.width === 2) val = mkInt(0, 65535);
          else if (m.width === 4) {
            const iv = mkInt(0, 0xffffffff);
            iv.fromStackDisp = m.disp;
            val = iv;
          }
        }
      } else if (baseNorm !== null && m.index === null && m.disp === 8 && m.width === 8) {
        const bIdx = gprIdx(arch, baseNorm);
        const bv = bIdx >= 0 ? (state.regs[bIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (!state.arenaDescWritten && bv.tag === "ptr" && bv.structType === "arena_v1" && bv.offLo === 0 && bv.offHi === 0) {
          // Loading `arena.cur` from `[arena_v1 + 8]`: produces a nullable cursor in region `"arena"`
          // with a fresh cursor identity and distinct base identity (never aliasing descriptor `bv.paramReg`).
          const cursorId = insn.offset + 1;
          clearArenaCursorId(next, cursorId);
          val = {
            tag: "ptr",
            paramReg: "$arena:" + bv.paramReg + ":" + String(cursorId),
            regions: ["arena"],
            access: "readwrite",
            fixedSpan: null,
            spanParamReg: null,
            spanScale: 1,
            spanMin: 0,
            offLo: 0,
            offHi: 0,
            maxOffMinusSpan: null,
            nullable: true,
            walks: [],
            structType: null,
            spanPoly: null,
            offPoly: null,
            offMaxPoly: null,
            symWalks: [],
            symWalks2D: [],
            arenaStructParam: bv.paramReg,
            arenaCursorId: cursorId,
            arenaAlignMask: null,
            arenaAlignOverflowOk: false,
            baseAlign: 1,
            offAlign: 1,
            absAlign: 1,
          };
        }
      } else {
        const w = m.width;
        if (w === 1) val = mkInt(0, 255);
        else if (w === 2) val = mkInt(0, 65535);
        else if (w === 4) {
          const symName = "L" + String(insn.offset);
          purgeSymVars(next, symName, false);
          const sym = polyVar(symName, 1);
          val = mkInt(0, 0xffffffff, null, null, 1, null, sym, sym);
        }
      }
    } else if (insn.immediateU32 !== null) {
      val = mkInt(insn.immediateU32, insn.immediateU32);
    } else if (insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) {
      val = mkInt(insn.immediate, insn.immediate);
    } else if (insn.immediate !== null && insn.immediate < 0 && insn.immediate >= -0x80000000 && insn.opWidth === 32) {
      // Signed 32-bit small negative constant (e.g. `mov r14d, -2` in `denoise_atrous`).
      val = mkInt(insn.immediate, insn.immediate);
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, val);
    finishFlags();
    if (
      insn.srcReg !== null &&
      insn.memAccess.length === 0 &&
      insn.opWidth === 64 &&
      (insn.dstSubReg === null || insn.dstSubReg === "full64") &&
      (insn.srcSubReg === null || insn.srcSubReg === "full64")
    ) {
      const dstN = archNormalizeReg(arch, insn.dstReg);
      const srcN = archNormalizeReg(arch, insn.srcReg);
      if (dstN !== srcN) {
        next.regAlias = { dst: dstN, src: srcN };
      }
    }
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
        (insn.dstSubReg === null ||
          insn.dstSubReg === "full64" ||
          (insn.dstSubReg === "low32" && origSrc.lo >= 0 && origSrc.hi <= 0xffffffff))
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
      if (sv.tag === "int" && sv.lo >= 0 && sv.hi <= mask) val = sv;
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
    const dstNorm = archNormalizeReg(arch, insn.dstReg);
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    const sv: CatRegVal = insn.srcReg !== null ? readGprSub(arch, state, insn.srcReg, insn.srcSubReg) : { tag: "other" };
    const joined = joinRegVal(dv, sv, false, aux.thresholds, stateVarMins(arch, state));
    const dstIdx = gprIdx(arch, dstNorm);
    if (joined.tag === "int" && dstIdx >= 0 && joined.maxDigits10 !== null && joined.maxDigits10 <= 10) {
      const cmovId = 0x40000 + dstIdx;
      clearRatioIdRefs(next, cmovId);
      joined.ratioId = cmovId;
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, joined);
    finishFlags();
    if (joined.tag === "int" && joined.ratioId !== null && joined.maxDigits10 !== null && joined.maxDigits10 >= 1 && joined.maxDigits10 <= 10) {
      for (let ci = 0; ci < 16; ci++) {
        const cName = arch.gpr64[ci] as string;
        if (cName === dstNorm) continue;
        const cv = next.regs[ci] as CatRegVal;
        if (cv.tag === "int" && cv.lo >= 0 && cv.hi <= 20) {
          // Check if `cName` carries an outer-loop linear cap `1 * cName + (-k) * outerReg <= M`:
          let linkedOuter = false;
          for (const cap of next.affineCaps) {
            if (cap.kind === "linear" && cap.regA === cName && cap.coeffA === 1 && cap.coeffB < 0) {
              addAffineCap(next, {
                kind: "digits",
                countReg: cName,
                valReg: dstNorm,
                valId: joined.ratioId,
                maxSum: cap.maxSum + joined.maxDigits10,
                outerReg: cap.regB,
                outerCoeff: cap.coeffB,
                awaitingNonZero: false,
                valClobbered: false,
              });
              linkedOuter = true;
            }
          }
          if (!linkedOuter) {
            addAffineCap(next, {
              kind: "digits",
              countReg: cName,
              valReg: dstNorm,
              valId: joined.ratioId,
              maxSum: cv.hi + joined.maxDigits10,
              outerReg: null,
              outerCoeff: 0,
              awaitingNonZero: false,
              valClobbered: false,
            });
          }
        }
      }
    }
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
          const rawOffLo = baseVal.offLo !== null ? baseVal.offLo + access.disp : null;
          const rawOffHi = baseVal.offHi !== null ? baseVal.offHi + access.disp : null;
          const offLo = rawOffLo !== null && rawOffLo >= -MAX_TRACKED && rawOffLo <= MAX_TRACKED ? rawOffLo : null;
          const offHi = rawOffHi !== null && rawOffHi >= -MAX_TRACKED && rawOffHi <= MAX_TRACKED ? rawOffHi : null;
          const maxOffMinusSpan = baseVal.maxOffMinusSpan !== null ? baseVal.maxOffMinusSpan + access.disp : null;
          const offPoly = baseVal.offPoly !== null ? polyAddConst(baseVal.offPoly, access.disp) : null;
          const offMaxPoly = baseVal.offMaxPoly !== null ? polyAddConst(baseVal.offMaxPoly, access.disp) : offPoly;
          const zeroDisp = access.disp === 0;
          val = {
            ...copyRegVal(baseVal) as PtrRegVal,
            offLo,
            offHi,
            maxOffMinusSpan,
            walks: shiftCatWalks(baseVal.walks, access.disp),
            structType: zeroDisp ? baseVal.structType : null,
            offPoly,
            offMaxPoly,
            symWalks: shiftSymWalks(baseVal.symWalks, access.disp),
            symWalks2D: shiftSymWalks2D(baseVal.symWalks2D, access.disp),
            arenaStructParam: zeroDisp ? baseVal.arenaStructParam : null,
            arenaCursorId: zeroDisp ? baseVal.arenaCursorId : null,
            arenaAlignMask: zeroDisp ? baseVal.arenaAlignMask : null,
            arenaAlignOverflowOk: zeroDisp ? baseVal.arenaAlignOverflowOk : false,
            offAlign: gcdAlign(baseVal.offAlign, access.disp),
            absAlign: gcdAlign(baseVal.absAlign, access.disp),
          };
        } else {
          const iIdx = gprIdx(arch, access.index);
          const idxVal = iIdx >= 0 ? (state.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
          if (idxVal.tag === "int" && idxVal.lo >= 0) {
            const idxLo = idxVal.lo * access.scale;
            const idxHi = hiMul(idxVal.hi, access.scale);
            const offLo = baseVal.offLo !== null ? baseVal.offLo + idxLo + access.disp : null;
            const offHi =
              baseVal.offHi !== null && isFiniteHi(idxHi) && baseVal.offHi + idxHi + access.disp <= MAX_TRACKED
                ? baseVal.offHi + idxHi + access.disp
                : null;
            let maxOffMinusSpan: number | null = null;
            if (
              access.scale === 1 &&
              baseVal.offLo === 0 &&
              baseVal.offHi === 0 &&
              idxVal.relReg !== null &&
              idxVal.relMaxOff !== null &&
              baseVal.spanParamReg !== null &&
              baseVal.spanScale === 1
            ) {
              const pIdx = gprIdx(arch, baseVal.spanParamReg);
              const eqParam = pIdx >= 0 ? (state.paramEq[pIdx] ?? null) : null;
              if (idxVal.relReg === baseVal.spanParamReg || (eqParam !== null && idxVal.relReg === eqParam)) {
                maxOffMinusSpan = idxVal.relMaxOff + access.disp;
              }
            }
            const idxExactP = idxVal.symExact !== null ? polyScale(idxVal.symExact, access.scale) : null;
            const idxMaxP = (idxVal.symMax ?? idxVal.symExact) !== null
              ? polyScale((idxVal.symMax ?? idxVal.symExact) as Poly, access.scale)
              : (idxHi <= MAX_TRACKED ? polyConst(idxHi) : null);
            let offPoly: Poly | null = null;
            if (baseVal.offPoly !== null && idxExactP !== null) {
              const s = polyAdd(baseVal.offPoly, idxExactP);
              offPoly = s !== null ? polyAddConst(s, access.disp) : null;
            }
            let offMaxPoly: Poly | null = null;
            const baseMaxP = baseVal.offMaxPoly ?? baseVal.offPoly ?? (baseVal.offHi !== null ? polyConst(baseVal.offHi) : null);
            if (baseMaxP !== null && idxMaxP !== null) {
              const s = polyAdd(baseMaxP, idxMaxP);
              offMaxPoly = s !== null ? polyAddConst(s, access.disp) : null;
            }
            if (offMaxPoly === null) offMaxPoly = offPoly;
            const stepAlign = idxVal.align * access.scale;
            val = {
              ...copyRegVal(baseVal) as PtrRegVal,
              offLo,
              offHi,
              maxOffMinusSpan,
              walks: [],
              structType: null,
              offPoly,
              offMaxPoly,
              symWalks: [],
              symWalks2D: [],
              arenaStructParam: null,
              arenaCursorId: null,
              arenaAlignMask: null,
              arenaAlignOverflowOk: false,
              offAlign: gcdAlign(gcdAlign(baseVal.offAlign, stepAlign), access.disp),
              absAlign: gcdAlign(gcdAlign(baseVal.absAlign, stepAlign), access.disp),
            };
          } else {
            val = {
              ...copyRegVal(baseVal) as PtrRegVal,
              offLo: null,
              offHi: null,
              maxOffMinusSpan: null,
              walks: [],
              structType: null,
              offPoly: null,
              offMaxPoly: null,
              symWalks: [],
              symWalks2D: [],
              arenaStructParam: null,
              arenaCursorId: null,
              arenaAlignMask: null,
              arenaAlignOverflowOk: false,
              offAlign: 1,
              absAlign: 1,
            };
          }
        }
      } else if (baseVal.tag === "int" && access.index === null) {
        const lo = baseVal.lo + access.disp;
        const hi = hiAdd(baseVal.hi, access.disp);
        const wLimit = widthMax(insn.opWidth);
        if (lo >= 0 && isFiniteHi(hi) && hi <= wLimit) {
          const align = Math.min(baseVal.align, exactAlign(access.disp));
          const symExact = baseVal.symExact !== null ? polyAddConst(baseVal.symExact, access.disp) : null;
          const symMax = baseVal.symMax !== null ? polyAddConst(baseVal.symMax, access.disp) : symExact;
          const iv = mkInt(
            lo,
            hi,
            baseVal.relReg,
            baseVal.relMaxOff !== null ? baseVal.relMaxOff + access.disp : null,
            align,
            null,
            symExact,
            symMax,
          );
          if (insn.opWidth === 64 && access.disp === -1 && baseVal.lo >= 1) {
            iv.pow2MaskOf = "cand:" + archNormalizeReg(arch, access.base);
          }
          val = iv;
        }
      } else if (baseVal.tag === "int" && access.index !== null) {
        const iIdx = gprIdx(arch, access.index);
        const idxVal = iIdx >= 0 ? (state.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (idxVal.tag === "int" && baseVal.lo >= 0 && idxVal.lo >= 0) {
          const lo = baseVal.lo + idxVal.lo * access.scale + access.disp;
          const hi = hiAdd(hiAdd(baseVal.hi, hiMul(idxVal.hi, access.scale)), access.disp);
          const wLimit = insn.opWidth === 64 ? UNBOUNDED_HI : widthMax(insn.opWidth);
          if (lo >= 0 && isFiniteHi(hi) && hi <= wLimit) {
            let symExact: Poly | null = null;
            if (baseVal.symExact !== null && idxVal.symExact !== null) {
              const sc = polyScale(idxVal.symExact, access.scale);
              const sum = sc !== null ? polyAdd(baseVal.symExact, sc) : null;
              symExact = sum !== null ? polyAddConst(sum, access.disp) : null;
            }
            let symMax: Poly | null = symExact;
            const bm = baseVal.symMax ?? baseVal.symExact;
            const im = idxVal.symMax ?? idxVal.symExact;
            if (symMax === null && bm !== null && im !== null) {
              const sc = polyScale(im, access.scale);
              const sum = sc !== null ? polyAdd(bm, sc) : null;
              symMax = sum !== null ? polyAddConst(sum, access.disp) : null;
            }
            const iv = mkInt(lo, hi, null, null, 1, null, symExact, symMax);
            // Track ratio and mul5Of for `lea r9, [r8 + r8*4]` (= 5 * r8) in fmt_u64_dec / fmt_i64_dec.
            if (
              archNormalizeReg(arch, access.base) === archNormalizeReg(arch, access.index) &&
              access.disp === 0
            ) {
              if (baseVal.ratio !== null) {
                iv.ratio = makeRatio(baseVal.ratio.baseId, baseVal.ratio.num * (1 + access.scale), baseVal.ratio.den);
              }
              if (insn.opWidth === 64 && access.scale === 4 && baseVal.div10Of !== null) {
                iv.mul5Of = baseVal.div10Of;
              }
            }
            val = iv;
          } else if (
            insn.opWidth === 64 &&
            archNormalizeReg(arch, access.base) === archNormalizeReg(arch, access.index) &&
            access.scale === 4 &&
            access.disp === 0 &&
            baseVal.div10Of !== null
          ) {
            const iv = mkInt(0, Number.MAX_SAFE_INTEGER);
            if (baseVal.ratio !== null) {
              iv.ratio = makeRatio(baseVal.ratio.baseId, baseVal.ratio.num * 5, baseVal.ratio.den);
            }
            iv.mul5Of = baseVal.div10Of;
            val = iv;
          }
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
        if (width === 64) {
          res = left;
        } else if (left.tag !== "ptr") {
          res = left;
        }
      } else if ((op === "eon" || op === "orn") && width === 32) {
        res = mkInt(0xffffffff, 0xffffffff);
      }
      // A 64-bit `eon`/`orn` of a value with itself sets every bit, which the tracked range
      // cannot hold: the result stays unknown.
    } else if (
      (op === "and" || op === "ands") &&
      insn.srcReg2 === null &&
      insn.immediate !== null
    ) {
      if (left.tag === "int" && left.lo >= 0) {
        res = andMaskCatalogInt(left, insn.immediate);
      } else if (insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) {
        // `x & imm` is never greater than `imm`, so a non-negative immediate bounds the
        // result even when the source's own range is unknown.
        res = mkInt(0, insn.immediate);
      }
    } else if (left.tag === "ptr" || right.tag === "ptr") {
      if ((op === "add" || op === "adds") && width === 64) {
        const ptrSide = left.tag === "ptr" ? left : (right.tag === "ptr" ? right : null);
        const intSide = left.tag === "ptr" ? right : (right.tag === "ptr" ? left : null);
        if (ptrSide !== null && intSide !== null && intSide.tag === "int" && intSide.lo >= 0) {
          if (intSide.lo === intSide.hi) {
            res = shiftCatalogPtr(ptrSide, intSide.lo);
          } else if (!ptrSide.nullable) {
            const offLo = ptrSide.offLo !== null ? ptrSide.offLo + intSide.lo : null;
            const offHi =
              ptrSide.offHi !== null && isFiniteHi(intSide.hi) && ptrSide.offHi + intSide.hi <= MAX_TRACKED
                ? ptrSide.offHi + intSide.hi
                : null;
            const offPoly =
              ptrSide.offPoly !== null && intSide.symExact !== null ? polyAdd(ptrSide.offPoly, intSide.symExact) : null;
            const baseMaxP =
              ptrSide.offMaxPoly ??
              ptrSide.offPoly ??
              (ptrSide.offHi !== null ? polyConst(ptrSide.offHi) : null);
            const idxMaxP =
              (intSide.symMax ?? intSide.symExact) ??
              (isFiniteHi(intSide.hi) && intSide.hi <= MAX_TRACKED ? polyConst(intSide.hi) : null);
            let offMaxPoly: Poly | null = null;
            if (baseMaxP !== null && idxMaxP !== null) {
              offMaxPoly = polyAdd(baseMaxP, idxMaxP);
            }
            if (offMaxPoly === null) offMaxPoly = offPoly;
            let maxOffMinusSpan: number | null = null;
            if (
              ptrSide.offLo === 0 &&
              ptrSide.offHi === 0 &&
              intSide.relReg !== null &&
              intSide.relMaxOff !== null &&
              ptrSide.spanParamReg !== null &&
              ptrSide.spanScale === 1
            ) {
              const pIdx = gprIdx(arch, ptrSide.spanParamReg);
              const eqParam = pIdx >= 0 ? (state.paramEq[pIdx] ?? null) : null;
              if (intSide.relReg === ptrSide.spanParamReg || (eqParam !== null && intSide.relReg === eqParam)) {
                maxOffMinusSpan = intSide.relMaxOff;
              }
            }
            res = {
              ...copyRegVal(ptrSide) as PtrRegVal,
              offLo,
              offHi,
              maxOffMinusSpan,
              walks: [],
              structType: null,
              offPoly,
              offMaxPoly,
              symWalks: [],
              symWalks2D: [],
              arenaStructParam: null,
              arenaCursorId: null,
              arenaAlignMask: null,
              arenaAlignOverflowOk: false,
              offAlign: gcdAlign(ptrSide.offAlign, intSide.align),
              absAlign: gcdAlign(ptrSide.absAlign, intSide.align),
            };
          }
        }
      } else if ((op === "sub" || op === "subs") && width === 64 && left.tag === "ptr" && rightExact !== null) {
        res = shiftCatalogPtr(left, -rightExact);
      }
    } else if (left.tag === "int" && right.tag === "int") {
      const bound = arm64AluBound(
        op,
        { lo: left.lo, hi: left.hi, align: left.align },
        { lo: right.lo, hi: right.hi, align: right.align },
        width,
        sameSources,
      );
      if (bound !== null) {
        let symExact: Poly | null = null;
        let symMax: Poly | null = null;
        let relReg: string | null = null;
        let relMaxOff: number | null = null;
        if ((op === "add" || op === "adds") && left.lo >= 0 && right.lo >= 0) {
          symExact = left.symExact !== null && right.symExact !== null ? polyAdd(left.symExact, right.symExact) : null;
          const lm = left.symMax ?? left.symExact;
          const rm = right.symMax ?? right.symExact;
          symMax = (lm !== null && rm !== null ? polyAdd(lm, rm) : null) ?? symExact;
          if (rightExact !== null && left.relReg !== null && left.relMaxOff !== null) {
            relReg = left.relReg;
            relMaxOff = left.relMaxOff + rightExact;
          } else if (left.lo === left.hi && right.relReg !== null && right.relMaxOff !== null) {
            relReg = right.relReg;
            relMaxOff = right.relMaxOff + left.lo;
          }
        } else if ((op === "sub" || op === "subs") && rightExact !== null && left.lo >= rightExact) {
          symExact = left.symExact !== null ? polyAddConst(left.symExact, -rightExact) : null;
          const lm = left.symMax ?? left.symExact;
          symMax = (lm !== null ? polyAddConst(lm, -rightExact) : null) ?? symExact;
          if (left.relReg !== null && left.relMaxOff !== null) {
            relReg = left.relReg;
            relMaxOff = left.relMaxOff - rightExact;
          }
        }
        res = mkInt(bound.lo, bound.hi, relReg, relMaxOff, bound.align, null, symExact, symMax);
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (
    arch.id === "linux-aarch64" &&
    op === "csel" &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    insn.srcReg2 !== null
  ) {
    const a = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
    const b = readGprSub(arch, state, insn.srcReg2, insn.dstSubReg);
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, joinRegVal(a, b, false));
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
    const dstNorm = archNormalizeReg(arch, insn.dstReg);
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, mkInt(0, 0, null, null, MAX_ALIGN));
    finishFlags();
    // Seed linear affine caps `4 * dst + other <= other.hi` when `other` is aligned to 4
    // (e.g. `xor eax, eax` with `ecx in [0, 60], align = 4` in `fmt_u64_hex`), and digit caps
    // `dst + digits10(other) <= other.maxDigits10` when `other` has a known decimal digit bound.
    for (let i = 0; i < 16; i++) {
      const rName = arch.gpr64[i] as string;
      if (rName === dstNorm) continue;
      const rv = next.regs[i] as CatRegVal;
      if (rv.tag === "int" && rv.hi >= 0 && rv.hi <= 64 && rv.align >= 4) {
        addAffineCap(next, { kind: "linear", regA: dstNorm, coeffA: 4, regB: rName, coeffB: 1, maxSum: rv.hi });
      }
      if (rv.tag === "int" && rv.lo >= 1 && rv.lo === rv.hi && rv.hi <= 16) {
        addAffineCap(next, { kind: "linear", regA: rName, coeffA: 1, regB: dstNorm, coeffB: -6, maxSum: rv.hi });
        addAffineCap(next, { kind: "linearLo", regA: rName, coeffA: 1, regB: dstNorm, coeffB: -2, minSum: rv.lo });
      }
      if (rv.tag === "int" && rv.maxDigits10 !== null && rv.maxDigits10 >= 1 && rv.maxDigits10 <= 20) {
        const freshId = rv.ratioId === null;
        const vId = rv.ratioId ?? (0x40000 + i);
        if (freshId) {
          clearRatioIdRefs(next, vId);
          rv.ratioId = vId;
        }
        addAffineCap(next, { kind: "digits", countReg: dstNorm, valReg: rName, valId: vId, maxSum: rv.maxDigits10, outerReg: null, outerCoeff: 0, awaitingNonZero: false, valClobbered: false });
      }
    }
    return { ok: true, state: next };
  }

  if (
    arch.id === "linux-aarch64" &&
    op === "mul" &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    insn.srcReg2 !== null
  ) {
    const srcSub = insn.opWidth === 32 ? "low32" : null;
    const left = readGprSub(arch, state, insn.srcReg, srcSub);
    const right = readGprSub(arch, state, insn.srcReg2, srcSub);
    let res: CatRegVal = insn.dstSubReg === "low32" ? mkInt(0, 0xffffffff) : { tag: "other" };
    if (left.tag === "int" && right.tag === "int" && left.lo >= 0 && right.lo >= 0) {
      const lo = left.lo * right.lo;
      const hi = hiMul(left.hi, right.hi);
      const wLimit = Math.min(MAX_TRACKED, widthMax(insn.opWidth));
      if (Number.isSafeInteger(lo) && isFiniteHi(hi) && hi <= wLimit) {
        const align = Math.min(MAX_ALIGN, left.align * right.align);
        const symExact = left.symExact !== null && right.symExact !== null ? polyMul(left.symExact, right.symExact) : null;
        const lm = left.symMax ?? left.symExact;
        const rm = right.symMax ?? right.symExact;
        const symMax = (lm !== null && rm !== null ? polyMul(lm, rm) : null) ?? symExact;
        res = mkInt(lo, hi, null, null, align, null, symExact, symMax);
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (arch.id === "linux-x86_64" && op === "imul" && insn.dstReg !== null) {
    let left: CatRegVal = { tag: "other" };
    let right: CatRegVal = { tag: "other" };
    if (insn.immediate !== null && insn.srcReg !== null) {
      // 3-operand `imul dst, src, imm`
      left = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
      if (insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) {
        right = mkInt(insn.immediate, insn.immediate);
      }
    } else if (insn.srcReg !== null) {
      // 2-operand `imul dst, src`
      left = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
      right = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
    } else if (insn.memAccess.length === 1) {
      // 2-operand `imul dst, [rsp + disp]`
      left = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
      const m = insn.memAccess[0]!;
      if (m.base !== null && archNormalizeReg(arch, m.base) === arch.stackReg && m.index === null) {
        const slot = state.stackSlots.get(m.disp);
        if (slot !== undefined && slot.width === m.width) right = slot.val;
      }
    }
    let res: CatRegVal = insn.dstSubReg === "low32" ? mkInt(0, 0xffffffff) : { tag: "other" };
    if (left.tag === "int" && right.tag === "int" && left.lo >= 0 && right.lo >= 0) {
      const lo = left.lo * right.lo;
      const hi = hiMul(left.hi, right.hi);
      const wLimit = insn.opWidth === 64 ? UNBOUNDED_HI : widthMax(insn.opWidth);
      const lm = left.symExact ?? left.symMax;
      const rm = right.symExact ?? right.symMax;
      const symMaxProd = (left.symExact !== null && right.symExact !== null ? polyMul(left.symExact, right.symExact) : null) ??
        (lm !== null && rm !== null ? polyMul(lm, rm) : null);
      const polyFitsWidth =
        symMaxProd !== null &&
        insn.opWidth === 32 &&
        polyProvesLeq(symMaxProd, polyConst(0xffffffff) as Poly, stateVarMins(arch, state), state.ineqs);
      if (Number.isSafeInteger(lo) && ((isFiniteHi(hi) && hi <= wLimit) || polyFitsWidth)) {
        const symExact = left.symExact !== null && right.symExact !== null ? polyMul(left.symExact, right.symExact) : null;
        const symMax = symMaxProd;
        const trueHi = isFiniteHi(hi) && hi <= wLimit ? hi : (polyFitsWidth ? 0xffffffff : UNBOUNDED_HI);
        const iv = mkInt(lo, trueHi, null, null, 1, null, symExact, symMax);
        // Track magic-multiplier ratio (e.g. `imul r9d, r8d, 0xcccd` with `r8d <= 65535`).
        if (left.ratioId !== null && right.lo === right.hi && right.lo > 0) {
          iv.ratio = makeRatio(left.ratioId, right.lo, 1);
        }
        res = iv;
      } else if (insn.opWidth === 64 && left.symExact !== null && right.symExact !== null) {
        // 64-bit product (e.g. `imul rax, r10` checking `w * h <= n_pixels` where w, h <= 16M -> 2^48 << 2^53).
        if (left.hi <= 0x1000000 && right.hi <= 0x1000000) {
          const symExact = polyMul(left.symExact, right.symExact);
          const prodHi = left.hi * right.hi;
          const iv = mkInt(0, prodHi < Number.MAX_SAFE_INTEGER ? prodHi : Number.MAX_SAFE_INTEGER, null, null, 1, null, symExact, symExact);
          res = iv;
        }
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  // AArch64 move-wide: `movz Rd, #imm16, lsl #shift` writes one exact constant, which is the
  // usual way a scalar leaf seeds a loop counter or an accumulator. `movn` and `movk` are
  // left unmodeled, because the decoded value is either a sign-wrapped pattern or a merge
  // into the register's old contents, and both stay unknown.
  if (
    arch.id === "linux-aarch64" &&
    insn.opClass === "mov" &&
    insn.opName === "movz" &&
    insn.dstReg !== null &&
    insn.srcReg === null &&
    insn.memAccess.length === 0 &&
    insn.immediate !== null &&
    insn.immediate >= 0 &&
    insn.immediate <= MAX_TRACKED
  ) {
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, mkInt(insn.immediate, insn.immediate));
    finishFlags();
    return { ok: true, state: next };
  }

  if (arch.id === "linux-x86_64" && op === "not" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = { tag: "other" };
    if (insn.opWidth === 64 && dv.tag === "int" && dv.pow2MaskOf !== null && dv.pow2MaskOf.startsWith("pow2:")) {
      const iv = mkInt(0, Number.MAX_SAFE_INTEGER);
      iv.notPow2MaskOf = dv.pow2MaskOf;
      res = iv;
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (arch.id === "linux-x86_64" && op === "neg" && insn.dstReg !== null) {
    const dstNorm = archNormalizeReg(arch, insn.dstReg);
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = insn.dstSubReg === "low32" ? mkInt(0, 0xffffffff) : { tag: "other" };
    if (insn.opWidth === 64 && dv.tag === "neg64") {
      // `neg r10` on a proven-negative signed 64-bit value ([-2^63, -1]) yields unsigned magnitude [1, 2^63] (<= 19 base-10 digits).
      const dIdx = gprIdx(arch, dstNorm);
      const wid = 0x40000 + dIdx;
      const iv = mkInt(1, UNBOUNDED_HI);
      clearRatioIdRefs(next, wid);
      iv.maxDigits10 = 19;
      iv.ratioId = wid;
      res = iv;
    } else if (dv.tag === "int" && dv.lo >= -0x7fffffff && dv.hi <= 0x7fffffff) {
      res = mkInt(-dv.hi, -dv.lo);
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    if (res.tag === "int" && res.maxDigits10 === 19 && res.ratioId !== null) {
      for (let ci = 0; ci < 16; ci++) {
        const cName = arch.gpr64[ci] as string;
        if (cName === dstNorm) continue;
        const cv = next.regs[ci] as CatRegVal;
        if (cv.tag === "int" && cv.lo >= 0 && cv.hi <= 4) {
          addAffineCap(next, { kind: "digits", countReg: cName, valReg: dstNorm, valId: res.ratioId, maxSum: cv.hi + 19, outerReg: null, outerCoeff: 0, awaitingNonZero: false, valClobbered: false });
        }
      }
    }
    return { ok: true, state: next };
  }

  if (
    arch.id === "linux-x86_64" &&
    (op === "add" || op === "sub" || op === "inc" || op === "dec") &&
    insn.dstReg !== null
  ) {
    const dstNorm = archNormalizeReg(arch, insn.dstReg);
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
    let customFlag: CatFlagFact | null = null;
    let skipGeomClearReg: string | null = null;
    let preservedHighZeroScan: HighZeroScan | null = null;

    if (dv.tag === "ptr") {
      if (dv.nullable && delta !== 0) {
        res = { tag: "other" };
      } else if (delta !== null) {
        const offLo = dv.offLo !== null && dv.offLo + delta >= 0 ? dv.offLo + delta : null;
        const offHi = dv.offHi !== null && dv.offHi + delta >= 0 && dv.offHi + delta <= MAX_TRACKED ? dv.offHi + delta : null;
        const maxOffMinusSpan = dv.maxOffMinusSpan !== null ? dv.maxOffMinusSpan + delta : null;
        const offPoly = dv.offPoly !== null ? polyAddConst(dv.offPoly, delta) : null;
        const offMaxPoly = dv.offMaxPoly !== null ? polyAddConst(dv.offMaxPoly, delta) : offPoly;
        const zeroDelta = delta === 0;
        res = offLo !== null
          ? {
              ...copyRegVal(dv) as PtrRegVal,
              offLo,
              offHi,
              maxOffMinusSpan,
              walks: shiftCatWalks(dv.walks, delta),
              structType: zeroDelta ? dv.structType : null,
              offPoly,
              offMaxPoly,
              symWalks: shiftSymWalks(dv.symWalks, delta),
              symWalks2D: shiftSymWalks2D(dv.symWalks2D, delta),
              arenaStructParam: zeroDelta ? dv.arenaStructParam : null,
              arenaCursorId: zeroDelta ? dv.arenaCursorId : null,
              arenaAlignMask: zeroDelta ? dv.arenaAlignMask : null,
              arenaAlignOverflowOk: zeroDelta ? dv.arenaAlignOverflowOk : false,
              offAlign: gcdAlign(dv.offAlign, delta),
              absAlign: gcdAlign(dv.absAlign, delta),
            }
          : { tag: "other" };
      } else if (op === "add" && insn.srcReg !== null) {
        const sv = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
        if (
          insn.opWidth === 64 &&
          dv.arenaStructParam !== null &&
          dv.arenaCursorId !== null &&
          !dv.nullable &&
          dv.arenaAlignMask === null &&
          dv.offLo === 0 &&
          dv.offHi === 0 &&
          sv.tag === "int" &&
          sv.pow2MaskOf !== null &&
          sv.pow2MaskOf.startsWith("pow2:")
        ) {
          // `add rax, rcx` aligning an arena cursor up by proven `2^k - 1`; requires `jb` overflow check
          // and matching `and rax, ~mask` using the exact same `sv.pow2MaskOf`!
          const alignCursorId = insn.offset + 1;
          clearArenaCursorId(next, alignCursorId);
          res = {
            ...copyRegVal(dv) as PtrRegVal,
            paramReg: "$arena:" + dv.arenaStructParam + ":" + String(alignCursorId),
            arenaCursorId: alignCursorId,
            arenaAlignMask: sv.pow2MaskOf,
            arenaAlignOverflowOk: false,
          };
          customFlag = { kind: "carryAdd", reg: dstNorm, isArenaAlign: true, isArenaEnd: false };
        } else if (dv.arenaStructParam !== null && dv.arenaCursorId !== null && !dv.nullable && dv.arenaAlignMask === null && dv.offLo === 0 && dv.offHi === 0 && sv.tag === "int" && sv.exactParam !== null) {
          // `add r8, rsi` computing `aligned_cur + size` for `cmp r8, [arena_v1 + 16]`;
          // bind the end-check strictly to `dv.arenaCursorId` (the exact cursor value being added).
          res = {
            tag: "arena_end",
            cursorId: dv.arenaCursorId,
            arenaStructParam: dv.arenaStructParam,
            spanParamReg: sv.exactParam,
            spanScale: 1,
            overflowOk: false,
          };
          customFlag = { kind: "carryAdd", reg: dstNorm, isArenaAlign: false, isArenaEnd: true };
        } else if (sv.tag === "int" && sv.lo >= 0) {
          const offLo = dv.offLo !== null ? dv.offLo + sv.lo : null;
          const offHi = dv.offHi !== null && dv.offHi + sv.hi <= MAX_TRACKED ? dv.offHi + sv.hi : null;
          const offPoly = dv.offPoly !== null && sv.symExact !== null ? polyAdd(dv.offPoly, sv.symExact) : null;
          const offMaxPoly =
            offPoly ??
            (dv.offMaxPoly !== null && (sv.symMax ?? sv.symExact) !== null
              ? polyAdd(dv.offMaxPoly, (sv.symMax ?? sv.symExact) as Poly)
              : null);
          const nextSymWalks: SymPtrWalk[] = [];
          if (sv.symExact !== null) {
            for (const sw of dv.symWalks) {
              const ni = polyAdd(sw.initPoly, sv.symExact);
              if (ni !== null) nextSymWalks.push({ counterReg: sw.counterReg, initPoly: ni, stridePoly: sw.stridePoly });
            }
          }
          const zeroAdd = sv.lo === 0 && sv.hi === 0;
          res = {
            ...copyRegVal(dv) as PtrRegVal,
            offLo,
            offHi,
            maxOffMinusSpan: null,
            walks: [],
            offPoly,
            offMaxPoly,
            symWalks: nextSymWalks,
            symWalks2D: [],
            arenaStructParam: zeroAdd ? dv.arenaStructParam : null,
            arenaCursorId: zeroAdd ? dv.arenaCursorId : null,
            arenaAlignMask: zeroAdd ? dv.arenaAlignMask : null,
            arenaAlignOverflowOk: zeroAdd ? dv.arenaAlignOverflowOk : false,
            structType: zeroAdd ? dv.structType : null,
            offAlign: gcdAlign(dv.offAlign, sv.align),
            absAlign: gcdAlign(dv.absAlign, sv.align),
          };
        } else {
          res = { ...copyRegVal(dv) as PtrRegVal, offLo: null, offHi: null, maxOffMinusSpan: null, walks: [], structType: null, offPoly: null, offMaxPoly: null, symWalks: [], symWalks2D: [], arenaStructParam: null, arenaCursorId: null, arenaAlignMask: null, arenaAlignOverflowOk: false, offAlign: 1, absAlign: 1 };
        }
      } else if (op === "sub" && insn.srcReg !== null) {
        // Pointer subtraction `sub ptrA, ptrB` with same non-synthetic base yields integer offset difference!
        const sv = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
        if (
          sv.tag === "ptr" &&
          sv.paramReg === dv.paramReg &&
          !dv.paramReg.startsWith("$arena") &&
          dv.offLo !== null &&
          sv.offHi !== null
        ) {
          let lo = dv.offLo - sv.offHi;
          const hi = dv.offHi !== null && sv.offLo !== null ? dv.offHi - sv.offLo : Number.MAX_SAFE_INTEGER;
          let symExact: Poly | null = null;
          if (dv.offPoly !== null && sv.offPoly !== null) {
            symExact = polySub(dv.offPoly, sv.offPoly);
          } else if (dv.symWalks.length > 0 && sv.offPoly !== null) {
            for (const sw of dv.symWalks) {
              const cIdx = gprIdx(arch, sw.counterReg);
              const cv = cIdx >= 0 ? (state.regs[cIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
              if (cv.tag === "int" && cv.symExact !== null) {
                const prod = polyMul(cv.symExact, sw.stridePoly);
                const sum = prod !== null ? polyAdd(sw.initPoly, prod) : null;
                if (sum !== null) {
                  symExact = polySub(sum, sv.offPoly);
                  break;
                }
              }
            }
          }
          if (symExact !== null) {
            // Compute guaranteed lower bound from variable minimums (e.g. 63 + 6*rdx + 3*rdx*rsi >= 72).
            const varMins = stateVarMins(arch, state);
            let minEval = 0;
            let allNonNeg = true;
            for (const term of symExact) {
              if (term.coeff < 0) {
                allNonNeg = false;
                break;
              }
              let prod = term.coeff;
              for (const v of term.vars) prod *= varMins.get(v) ?? 0;
              minEval += prod;
            }
            if (allNonNeg && minEval > lo) lo = minEval;
          }
          let symMax: Poly | null = symExact;
          if (symMax === null && dv.offMaxPoly !== null && sv.offPoly !== null) {
            symMax = polySub(dv.offMaxPoly, sv.offPoly);
          }
          if (lo >= 0) {
            res = mkInt(lo, hi < Number.MAX_SAFE_INTEGER ? hi : Number.MAX_SAFE_INTEGER, null, null, 1, null, symExact, symMax);
          }
        } else {
          res = { ...copyRegVal(dv) as PtrRegVal, offLo: null, offHi: null, maxOffMinusSpan: null, walks: [], structType: null, offPoly: null, offMaxPoly: null, symWalks: [], symWalks2D: [], arenaStructParam: null, arenaCursorId: null, arenaAlignMask: null, arenaAlignOverflowOk: false, offAlign: 1, absAlign: 1 };
        }
      } else {
        res = { ...copyRegVal(dv) as PtrRegVal, offLo: null, offHi: null, maxOffMinusSpan: null, walks: [], structType: null, offPoly: null, offMaxPoly: null, symWalks: [], symWalks2D: [], arenaStructParam: null, arenaCursorId: null, arenaAlignMask: null, arenaAlignOverflowOk: false, offAlign: 1, absAlign: 1 };
      }
    } else if (dv.tag === "int" && delta !== null) {
      const lo = dv.lo + delta;
      const hi = hiAdd(dv.hi, delta);
      const wLimit = widthMax(insn.opWidth);
      const hasDiv10Correction = (divId: number | null): boolean => {
        if (divId === null) return false;
        for (let ri = 0; ri < state.regs.length; ri++) {
          const rv = state.regs[ri] as CatRegVal;
          if (rv.tag === "int" && rv.rem10Of === divId && rv.lo >= 10) return true;
        }
        return false;
      };
      const subImmAmt = op === "dec" ? 1 : (op === "sub" && insn.immediate !== null ? insn.immediate : -1);
      const sMaxW = signMax(insn.opWidth);
      const sMinW = insn.opWidth === 64 ? -0x80000000 : -(sMaxW + 1);
      if (
        subImmAmt >= 0 &&
        subImmAmt <= sMaxW &&
        dv.lo >= -0x7fffffff &&
        dv.lo - subImmAmt >= sMinW &&
        isFiniteHi(dv.hi) &&
        dv.hi <= sMaxW
      ) {
        const imm = subImmAmt;
        // `sub reg, imm` / `dec reg` on signed-range integer sets SF/ZF (`subImm`) for `jns`/`js`/`je`/`jne`!
        const align = Math.min(dv.align, exactAlign(delta));
        const symExact = lo >= 0 && dv.symExact !== null ? polyAddConst(dv.symExact, delta) : null;
        const symMax = dv.symMax !== null ? polyAddConst(dv.symMax, delta) : symExact;
        res = mkInt(lo, hi, lo >= 0 ? dv.relReg : null, lo >= 0 && dv.relMaxOff !== null ? dv.relMaxOff + delta : null, align, null, symExact, symMax);
        const nonNegHi = dv.lo >= 0 && hi >= 0 ? hi : (dv.lo >= 0 ? 0 : null);
        const nonNegAlign = Math.min(dv.align, exactAlign(imm));
        const alignedScanStep =
          state.highZeroScan !== null &&
          state.highZeroScan.shiftReg === dstNorm &&
          state.highZeroScan.aboveOffset === 0 &&
          imm === state.highZeroScan.bits &&
          dv.lo >= 0 &&
          dv.align >= state.highZeroScan.bits;
        customFlag = alignedScanStep
          ? { kind: "subImm", width: insn.opWidth, reg: dstNorm, imm, nonNegHi, nonNegAlign, subFromAlignedNonNeg: true }
          : { kind: "subImm", width: insn.opWidth, reg: dstNorm, imm, nonNegHi, nonNegAlign };
        if (alignedScanStep && state.highZeroScan !== null) {
          preservedHighZeroScan = {
            valReg: state.highZeroScan.valReg,
            shiftReg: state.highZeroScan.shiftReg,
            bits: state.highZeroScan.bits,
            aboveOffset: state.highZeroScan.bits,
          };
        }
      } else if (lo >= -0x80000000 && isFiniteHi(hi) && hi <= wLimit && (lo >= 0 || dv.lo < 0)) {
        const align = lo >= 0 ? Math.min(dv.align, exactAlign(delta)) : 1;
        const symExact = dv.symExact !== null ? polyAddConst(dv.symExact, delta) : null;
        const symMax = dv.symMax !== null ? polyAddConst(dv.symMax, delta) : symExact;
        const iv = mkInt(lo, hi, dv.relReg, dv.relMaxOff !== null ? dv.relMaxOff + delta : null, align, null, symExact, symMax);
        // Preserve `div10Of` ONLY when `r10 - 10*r8 >= 10` (`rem10Of === dv.div10Of && lo >= 10`) is proven!
        if (op === "inc" && insn.opWidth === 64 && dv.div10Of !== null && hasDiv10Correction(dv.div10Of)) {
          iv.div10Of = dv.div10Of;
          consumeRem10State(next, dv.div10Of);
        }
        res = iv;
      } else if (op === "inc" && insn.opWidth === 64 && dv.div10Of !== null && hasDiv10Correction(dv.div10Of)) {
        const iv = mkInt(0, Number.MAX_SAFE_INTEGER);
        iv.div10Of = dv.div10Of;
        consumeRem10State(next, dv.div10Of);
        res = iv;
      }
    } else if (dv.tag === "int" && (insn.srcReg !== null || insn.memAccess.length === 1)) {
      let sv: CatRegVal = { tag: "other" };
      if (insn.srcReg !== null) {
        sv = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
      } else if (insn.memAccess.length === 1) {
        const m = insn.memAccess[0]!;
        if (m.base !== null && archNormalizeReg(arch, m.base) === arch.stackReg && m.index === null) {
          const slot = state.stackSlots.get(m.disp);
          if (slot !== undefined && slot.width === m.width) sv = slot.val;
        }
      }
      if (sv.tag === "int") {
        // Track doubling of geometric shift counter `add ecx, ecx` ONLY when `ecx in [4, 63]`
        // (promoting `PENDING:rcx` -> `rcx` while scrubbing all stale `SHR:rcx` copies!).
        if (
          op === "add" &&
          insn.opWidth >= 32 &&
          insn.srcReg !== null &&
          archNormalizeReg(arch, insn.srcReg) === dstNorm &&
          dv.lo >= 4 &&
          dv.hi <= 63
        ) {
          clearGeomShiftReg(next, dstNorm, true);
          skipGeomClearReg = dstNorm;
        }
        // Track rational addition `add r8, r9` (both bounded by same `baseId` in fmt_u64_dec / fmt_i64_dec).
        let nextRatio: RatioBound | null = null;
        let nextGeom: string | null = null;
        if (
          op === "add" &&
          insn.opWidth === 64 &&
          dv.lo >= 0 &&
          sv.lo >= 0 &&
          dv.ratio !== null &&
          sv.ratio !== null &&
          dv.ratio.baseId === sv.ratio.baseId
        ) {
          if (
            dv.geomShiftReg !== null &&
            dv.geomShiftReg !== "READY4" &&
            !dv.geomShiftReg.startsWith("PENDING:") &&
            !dv.geomShiftReg.startsWith("SHR:") &&
            sv.geomShiftReg === "SHR:" + dv.geomShiftReg &&
            dv.ratio.num * 5 <= dv.ratio.den * 4
          ) {
            const shIdx = gprIdx(arch, dv.geomShiftReg);
            const shVal = shIdx >= 0 ? (state.regs[shIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (shVal.tag === "int" && shVal.lo >= 4 && shVal.hi <= 63) {
              // (4/5)*(1 - 2^-cl) + (4/5)*(1 - 2^-cl)*2^-cl = (4/5)*(1 - 2^(-2*cl))!
              nextRatio = { ...dv.ratio };
              nextGeom = "PENDING:" + dv.geomShiftReg;
            }
          } else {
            nextRatio = ratioAdd(dv.ratio, sv.ratio);
            // Recognize exact 3/4 == (4/5)*(1 - 2^-4) starting point for geometric series!
            if (nextRatio !== null && nextRatio.num === 3 && nextRatio.den === 4) {
              nextGeom = "READY4";
            }
          }
        }
        let lo = op === "add" ? dv.lo + sv.lo : dv.lo - sv.hi;
        const hi = op === "add" ? hiAdd(dv.hi, sv.hi) : hiSub(dv.hi, sv.lo);
        // For `sub dst, src` when `src < dst` was already proven symbolically (e.g. `r11d < r10d` in `bvh_traverse`),
        // `dst - src >= 1` is guaranteed non-negative even though `dv.lo - sv.hi < 0`!
        if (op === "sub" && lo < 0 && dv.symExact !== null && sv.symMax !== null) {
          const vm = stateVarMins(arch, state);
          const svPlus1 = polyAddConst(sv.symMax, 1);
          if (svPlus1 !== null && polyProvesLeq(svPlus1, dv.symExact, vm, state.ineqs)) {
            lo = 1;
          } else if (polyProvesLeq(sv.symMax, dv.symExact, vm, state.ineqs)) {
            lo = 0;
          }
        }
        const wLimit = insn.opWidth === 64 ? Number.MAX_SAFE_INTEGER : widthMax(insn.opWidth);
        let symExact: Poly | null = null;
        let symMax: Poly | null = null;
        const dEx = dv.symExact;
        const srcSymName =
          insn.srcReg !== null && sv.lo >= 0
            ? "R_" + archNormalizeReg(arch, insn.srcReg) + "_" + String(insn.opWidth)
            : null;
        const srcTempVar = srcSymName !== null ? polyVar(srcSymName, 1) : null;
        const sEx = sv.symExact ?? srcTempVar;
        if (op === "add") {
          if (dEx !== null && sv.symExact !== null) symExact = polyAdd(dEx, sv.symExact);
          const dm = dv.symMax ?? dEx;
          let cancelsTemp = false;
          if (dm !== null && srcSymName !== null) {
            for (let ti = 0; ti < dm.length; ti++) {
              const term = dm[ti]!;
              if (term.coeff < 0 && term.vars.indexOf(srcSymName) >= 0) {
                cancelsTemp = true;
                break;
              }
            }
          }
          const sm = cancelsTemp ? srcTempVar : (sv.symExact ?? sv.symMax ?? srcTempVar);
          if (dm !== null && sm !== null) symMax = polyAdd(dm, sm);
        } else {
          if (dEx !== null && sEx !== null) symExact = polySub(dEx, sEx);
          symMax = symExact;
        }
        const addPolyFits =
          symMax !== null &&
          insn.opWidth === 32 &&
          polyProvesLeq(symMax, polyConst(0xffffffff) as Poly, stateVarMins(arch, state), state.ineqs);
        const nextMul10 =
          op === "add" && insn.opWidth === 64 && insn.srcReg !== null && archNormalizeReg(arch, insn.srcReg) === dstNorm && dv.mul5Of !== null
            ? dv.mul5Of
            : null;
        const nextRem10 =
          op === "sub" &&
          insn.opWidth === 64 &&
          sv.mul10Of !== null &&
          (dv.ratioId === sv.mul10Of ||
            (dv.ratio !== null && dv.ratio.baseId === sv.mul10Of && dv.ratio.num === dv.ratio.den))
            ? sv.mul10Of
            : null;
        if (lo >= 0 && ((isFiniteHi(hi) && hi <= wLimit) || addPolyFits)) {
          const trueHi =
            isFiniteHi(hi) && hi <= wLimit
              ? hi
              : (addPolyFits ? 0xffffffff : UNBOUNDED_HI);
          const iv = mkInt(lo, trueHi, null, null, 1, null, symExact, symMax);
          iv.ratio = nextRatio;
          iv.geomShiftReg = nextGeom;
          iv.mul10Of = nextMul10;
          iv.rem10Of = nextRem10;
          res = iv;
        } else if (nextRatio !== null || nextMul10 !== null || nextRem10 !== null) {
          const iv = mkInt(0, Number.MAX_SAFE_INTEGER);
          iv.ratio = nextRatio;
          iv.geomShiftReg = nextGeom;
          iv.mul10Of = nextMul10;
          iv.rem10Of = nextRem10;
          res = iv;
        }
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    // When `mov ecx, 4` runs while a register has `geomShiftReg === "READY4"`, bind it to `"rcx"`.
    finishFlags(customFlag, skipGeomClearReg);
    if (preservedHighZeroScan !== null) {
      next.highZeroScan = preservedHighZeroScan;
    }
    return { ok: true, state: next };
  }

  if (op === "and" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = { tag: "other" };
    if (
      insn.opWidth === 64 &&
      dv.tag === "ptr" &&
      !dv.nullable &&
      dv.offLo === 0 &&
      dv.offHi === 0 &&
      dv.arenaCursorId !== null &&
      dv.arenaAlignMask !== null &&
      dv.arenaAlignOverflowOk &&
      insn.srcReg !== null
    ) {
      const sv = readGprSub(arch, state, insn.srcReg, insn.srcSubReg);
      if (sv.tag === "int" && sv.notPow2MaskOf === dv.arenaAlignMask && dv.arenaStructParam !== null) {
        const alignedId = insn.offset + 1;
        clearArenaCursorId(next, alignedId);
        res = {
          ...copyRegVal(dv) as PtrRegVal,
          paramReg: "$arena:" + dv.arenaStructParam + ":" + String(alignedId),
          arenaCursorId: alignedId,
          arenaAlignMask: null,
          arenaAlignOverflowOk: false,
        };
      }
    } else if (dv.tag === "int" && dv.lo >= 0) {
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

  if ((op === "shl" || (arch.id === "linux-aarch64" && op === "lsl")) && insn.dstReg !== null) {
    const srcReg = arch.id === "linux-aarch64" && insn.srcReg !== null ? insn.srcReg : insn.dstReg;
    const srcSub = arch.id === "linux-aarch64" && insn.opWidth === 32 ? "low32" : insn.dstSubReg;
    const dv = readGprSub(arch, state, srcReg, srcSub);
    let res: CatRegVal = { tag: "other" };
    if (dv.tag === "int" && dv.lo >= 0 && insn.immediate !== null && insn.immediate >= 0 && insn.immediate < insn.opWidth) {
      const f = Math.pow(2, insn.immediate);
      const wLimit = arch.id === "linux-aarch64"
        ? Math.min(MAX_TRACKED, widthMax(insn.opWidth))
        : (insn.opWidth === 64 ? UNBOUNDED_HI : widthMax(insn.opWidth));
      const shiftedHi = hiMul(dv.hi, f);
      if (isFiniteHi(shiftedHi) && shiftedHi <= wLimit) {
        const align = Math.min(MAX_ALIGN, dv.align * f);
        const symExact = dv.symExact !== null ? polyScale(dv.symExact, f) : null;
        const symMax = (dv.symMax ?? dv.symExact) !== null ? polyScale((dv.symMax ?? dv.symExact) as Poly, f) : null;
        res = mkInt(dv.lo * f, shiftedHi, null, null, align, null, symExact, symMax);
      }
    }
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    return { ok: true, state: next };
  }

  if (op === "shr" && insn.dstReg !== null) {
    const dv = readGprSub(arch, state, insn.dstReg, insn.dstSubReg);
    let res: CatRegVal = { tag: "other" };
    if (dv.tag === "int" && dv.lo >= 0) {
      if (insn.immediate !== null && insn.immediate > 0 && insn.immediate < insn.opWidth) {
        const f = Math.pow(2, insn.immediate);
        const lo = Math.floor(dv.lo / f);
        const hi = hiDivFloor(dv.hi, f);
        const relReg = dv.relReg;
        const relMaxOff =
          relReg !== null && dv.relMaxOff !== null && dv.lo >= 2
            ? dv.relMaxOff - 1
            : dv.relMaxOff;
        const iv = mkInt(lo, hi, relReg, relMaxOff);
        // Track rational upper bound for div10 proofs.
        const baseRatio = dv.ratio ?? (dv.ratioId !== null ? makeRatio(dv.ratioId, 1, 1) : null);
        if (baseRatio !== null) {
          // If geometric series `<= (4/5)*(1 - 2^-cl) * base <= (4/5) * base`, `shr 3` gives `<= (1/10) * base`!
          if (
            insn.opWidth === 64 &&
            insn.immediate === 3 &&
            (dv.geomShiftReg === "READY4" || dv.geomShiftReg === "rcx" || dv.geomShiftReg === "PENDING:rcx") &&
            baseRatio.num * 5 <= baseRatio.den * 4
          ) {
            iv.ratio = makeRatio(baseRatio.baseId, 1, 10);
            iv.div10Of = baseRatio.baseId;
          } else {
            const shifted = ratioShr(baseRatio, insn.immediate);
            iv.ratio = shifted;
            if (shifted !== null) {
              if (10 * shifted.num <= shifted.den) {
                iv.div10Of = shifted.baseId;
              } else if (shifted.num === 52429 && shifted.den === 524288 && dv.hi <= 65535 * 52429) {
                // `floor(52429 * x / 524288) == floor(x / 10)` for all 0 <= x <= 65535!
                iv.div10Of = shifted.baseId;
              }
            }
          }
        }
        if (iv.div10Of !== null) {
          consumeRem10State(next, iv.div10Of);
        }
        res = iv;
      } else if (insn.immediate === null) {
        // Variable shift `shr dst, cl`:
        const iv = mkInt(0, dv.hi);
        const rcxIdx = gprIdx(arch, "rcx");
        const rcxVal = rcxIdx >= 0 ? (state.regs[rcxIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        if (
          insn.opWidth === 64 &&
          dv.geomShiftReg === "rcx" &&
          dv.ratio !== null &&
          dv.ratio.num * 5 <= dv.ratio.den * 4 &&
          rcxVal.tag === "int" &&
          rcxVal.lo >= 4 &&
          rcxVal.hi <= 63
        ) {
          iv.ratio = { ...dv.ratio };
          iv.geomShiftReg = "SHR:rcx";
        }
        res = iv;
      } else {
        res = mkInt(0, dv.hi);
      }
    }
    const prevAlias = state.regAlias;
    writeGpr(arch, next, insn.dstReg, insn.dstSubReg, res);
    finishFlags();
    if (
      insn.opWidth === 64 &&
      insn.immediate === null &&
      insn.srcReg === null &&
      prevAlias !== null &&
      prevAlias.dst === archNormalizeReg(arch, insn.dstReg)
    ) {
      next.shrByCl = { dstReg: prevAlias.dst, valReg: prevAlias.src };
    }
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

/**
 * The monotone step of an AArch64 counter update, or 0 when the update is not a proven step.
 *
 * AArch64 arithmetic is three-address, so a counter update is `add Rd, Rn, Rm` or
 * `add Rd, Rn, #imm` with `Rd == Rn`; the destination has to be the counter itself, read from
 * its own value. The step must advance it: an immediate in `1..4096`, or a register proven
 * `>= 1` after its shift or extension. Neither the update nor the subtraction may wrap or
 * underflow at the encoded width. A register step that may be zero, or that the model cannot
 * bound at all, is not a step, so the loop certificate fails closed instead of assuming that
 * the counter moves.
 */
function arm64CatalogStepSign(
  arch: ArchDescriptor,
  insn: DecodedInsn,
  state: CatState | null,
  val: CatRegVal,
  reg: string,
): number {
  if (insn.opName !== "add" && insn.opName !== "sub") return 0;
  if (insn.srcReg === null || archNormalizeReg(arch, insn.srcReg) !== reg) return 0;
  if (val.tag !== "int" || val.lo < 0) return 0;
  const width = insn.opWidth === 32 ? 32 : 64;
  const widthLimit = width === 32 ? 0xffffffff : Number.MAX_SAFE_INTEGER;
  let stepLo: number;
  let stepHi: number;
  if (insn.srcReg2 === null) {
    if (insn.immediate === null || insn.immediate < 1 || insn.immediate > 4096) return 0;
    stepLo = insn.immediate;
    stepHi = insn.immediate;
  } else {
    if (state === null) return 0;
    const modifier = insn.src2Modifier === undefined ? null : insn.src2Modifier;
    const raw = readGprSub(arch, state, insn.srcReg2, width === 32 ? "low32" : null);
    const rhs = applyCatalogModifier(raw, modifier, width);
    if (rhs.tag !== "int" || rhs.lo < 1) return 0;
    stepLo = rhs.lo;
    stepHi = rhs.hi;
  }
  if (insn.opName === "add") {
    // No wrap: every value the counter can hold, plus the largest step, stays in the width.
    if (!isFiniteHi(val.hi) || val.hi + stepHi > widthLimit) return 0;
    return stepLo >= 1 ? 1 : 0;
  }
  // No underflow: the counter cannot pass zero.
  if (val.lo < stepHi) return 0;
  return -1;
}

/** Monotone step direction of `insn` on `reg`: +1 increasing, -1 decreasing, 0 non-monotone. */
function catalogStepSign(arch: ArchDescriptor, insn: DecodedInsn, state: CatState | null, reg: string): number {
  if (insn.dstReg === null || archNormalizeReg(arch, insn.dstReg) !== reg) return 0;
  if (insn.dstSubReg !== null && insn.dstSubReg !== "full64" && insn.dstSubReg !== "low32") return 0;
  const val = state !== null ? (state.regs[gprIdx(arch, reg)] as CatRegVal) : ({ tag: "other" } as CatRegVal);
  const wide = insn.opWidth === 64 || (insn.opWidth === 32 && val.tag === "int" && val.hi <= 0x7fffffff);
  if (!wide) return 0;
  if (arch.id === "linux-aarch64") {
    return arm64CatalogStepSign(arch, insn, state, val, reg);
  }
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

function insnEffectiveWrites(
  insn: DecodedInsn,
  callClobbersByOffset: ReadonlyMap<number, readonly string[]> | null,
): readonly string[] {
  if (insn.opClass === "call" && callClobbersByOffset !== null) {
    return callClobbersByOffset.get(insn.offset) ?? insn.writesRegs;
  }
  return insn.writesRegs;
}

function checkLoops(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly (CatState | null)[],
  contract: RoutineContract,
  aux: VerifyAux,
  callClobbersByOffset: ReadonlyMap<number, readonly string[]> | null = null,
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

    // 1. Standard single monotone induction register (including `sub reg, k; jns` signed-exit
    //    decreasing counters and signed small-range `[-2, 2]` increasing counters).
    if (!certified) {
      for (const reg of arch.gpr64) {
        if (reg === arch.stackReg) continue;
        let commonSign = 0;
        let ok = true;

        for (const idx of unionBody) {
          const insn = insns[idx] as DecodedInsn;
          let writes = false;
          for (const w of insnEffectiveWrites(insn, callClobbersByOffset)) {
            if (archNormalizeReg(arch, w) === reg) {
              writes = true;
              break;
            }
          }
          if (!writes) continue;
          const st = states[idx] ?? null;
          const sign = insn.opClass === "call" ? 0 : catalogStepSign(arch, insn, st, reg);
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
            // Allow `sub reg, k` followed directly by `jns` when `beforeVal.lo >= 0` and `beforeVal.hi <= 0x7fffffff`,
            // ONLY when `jns` has `idx` as its sole predecessor and its fallthrough (negative result) exits `unionBody`!
            const nextInsn = insns[idx + 1];
            const nextPreds = cfg.pred[idx + 1] ?? [];
            const negFallExits =
              nextInsn !== undefined &&
              (nextInsn.terminates || idx + 2 >= insns.length || unionBody.indexOf(idx + 2) < 0);
            const exitsOnNeg =
              (insn.opName === "sub" || insn.opName === "dec") &&
              nextInsn !== undefined &&
              nextInsn.opClass === "jcc" &&
              nextInsn.condition === "ns" &&
              nextPreds.length === 1 &&
              nextPreds[0] === idx &&
              negFallExits &&
              beforeVal.lo >= 0 &&
              beforeVal.hi <= 0x7fffffff;
            if (!exitsOnNeg && beforeVal.lo < decAmt) {
              ok = false;
              break;
            }
          }
        }
        if (!ok || commonSign === 0) continue;

        for (const loop of headerLoops) {
          let domUpdate = false;
          for (const idx of loop.body) {
            const insn = insns[idx] as DecodedInsn;
            if (insn.opClass === "call") continue;
            for (const w of insn.writesRegs) {
              if (archNormalizeReg(arch, w) === reg && dominates(cfg, idx, loop.back)) {
                domUpdate = true;
                break;
              }
            }
            if (domUpdate) break;
          }
          if (!domUpdate) {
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
            backState = refineCatalogInsnBranch(arch, backStateRaw, backInsn, isTaken, aux, loop.back);
          }
          const backVal = backState === null ? null : (backState.regs[gprIdx(arch, reg)] as CatRegVal);
          const capHi = backState !== null ? affineCapUpper(arch, backState, reg) : null;
          const effHi = backVal !== null && backVal.tag === "int"
            ? (capHi !== null && capHi < backVal.hi ? capHi : backVal.hi)
            : Number.POSITIVE_INFINITY;
          // Allow large image/array bounded counters up to MAX_TRACKED when symMax or relReg proves upper bound!
          const hasSymUpper = backVal !== null && backVal.tag === "int" && (backVal.symMax !== null || backVal.relReg !== null);
          const hiCap = commonSign < 0 || hasSymUpper ? MAX_TRACKED : WIDEN_CAP;
          const loOk = backVal !== null && backVal.tag === "int" && (backVal.lo >= 0 || (commonSign > 0 && backVal.lo >= -1024 && effHi <= 1024));
          if (backVal === null || backVal.tag !== "int" || effHi > hiCap || !loOk) {
            ok = false;
            break;
          }
        }

        if (ok) {
          certified = true;
          break;
        }
      }
    }

    // 3. Strictly-decreasing `div10` register (e.g. `mov r10, r8` where `r8.div10Of === r10.ratioId`,
    //    `test r10, r10; jne header`): terminates in <= 20 iterations for any 64-bit unsigned value!
    if (!certified) {
      for (const reg of arch.gpr64) {
        if (reg === arch.stackReg) continue;
        let allDiv10 = true;
        let writeCount = 0;
        let updateIdx = -1;
        let updateCurLo = 0;
        for (const idx of unionBody) {
          const insn = insns[idx] as DecodedInsn;
          let writes = false;
          for (const w of insnEffectiveWrites(insn, callClobbersByOffset)) {
            if (archNormalizeReg(arch, w) === reg) {
              writes = true;
              break;
            }
          }
          if (!writes) continue;
          writeCount += 1;
          updateIdx = idx;
          const st = states[idx] ?? null;
          if (st === null || insn.opClass === "call" || insn.opName !== "mov" || insn.srcReg === null || insn.memAccess.length !== 0) {
            allDiv10 = false;
            break;
          }
          const curVal = st.regs[gprIdx(arch, reg)] as CatRegVal;
          const srcVal = st.regs[gprIdx(arch, archNormalizeReg(arch, insn.srcReg))] as CatRegVal;
          if (
            curVal.tag !== "int" ||
            curVal.lo < 0 ||
            curVal.ratioId === null ||
            srcVal.tag !== "int" ||
            srcVal.lo < 0 ||
            srcVal.div10Of !== curVal.ratioId
          ) {
            allDiv10 = false;
            break;
          }
          updateCurLo = curVal.lo;
        }
        if (allDiv10 && writeCount === 1 && updateIdx >= 0) {
          let domAll = true;
          for (const loop of headerLoops) {
            if (!dominates(cfg, updateIdx, loop.back)) {
              domAll = false;
              break;
            }
            // Require either a pre-update zero exit (`curVal.lo >= 1`) or `q > 0` on the loop back edge
            // so `0 -> floor(0 / 10) = 0` cannot spin forever.
            if (updateCurLo < 1) {
              const backStateRaw = states[loop.back] ?? null;
              if (backStateRaw === null) {
                domAll = false;
                break;
              }
              const backInsn = insns[loop.back] as DecodedInsn;
              let backState: CatState | null = backStateRaw;
              if (backInsn.opClass === "jcc" && backInsn.condition !== null) {
                const isTaken = backInsn.branchTarget === (insns[loop.header] as DecodedInsn).offset;
                backState = refineCatalogInsnBranch(arch, backStateRaw, backInsn, isTaken, aux, loop.back);
              }
              const backVal = backState === null ? null : (backState.regs[gprIdx(arch, reg)] as CatRegVal);
              if (backVal === null || backVal.tag !== "int" || backVal.lo < 1) {
                domAll = false;
                break;
              }
            }
          }
          if (domAll) {
            certified = true;
            break;
          }
        }
      }
    }

    // 4. Monotone local stack-slot counter `[rsp + disp]` (e.g. `inc DWORD PTR [rsp+0xc]` in
    //    `bvh_build_sah`, or `mov r10d, [rsp+0x20]; test r10d, r10d; je exit; dec r10d; mov [rsp+0x20], r10d`
    //    in `bvh_traverse`) dominating every back edge!
    //    Require constant `rsp` (`frameBytes` and `pushed.length` identical across the entire `unionBody`,
    //    with no `push`/`pop`/`sub rsp`/`add rsp` inside the loop) so a shifted `[rsp+disp2]` write
    //    cannot alias and reset the counter behind the displacement check's back.
    if (!certified) {
      const hdrState = states[header] ?? null;
      let rspInvariant = hdrState !== null;
      if (hdrState !== null) {
        for (const idx of unionBody) {
          const insn = insns[idx] as DecodedInsn;
          const st = states[idx] ?? null;
          if (
            st === null ||
            st.frameBytes !== hdrState.frameBytes ||
            st.pushed.length !== hdrState.pushed.length ||
            insn.opClass === "call" ||
            insn.opClass === "push" ||
            insn.opClass === "pop" ||
            insn.writesRegs.indexOf(arch.stackReg) >= 0
          ) {
            rspInvariant = false;
            break;
          }
        }
      }
      const candidateDisps: number[] = [];
      if (rspInvariant) {
        for (const idx of unionBody) {
          const insn = insns[idx] as DecodedInsn;
          if (insn.memAccess.length === 1) {
            const m = insn.memAccess[0]!;
            if (m.kind !== "read" && m.base !== null && archNormalizeReg(arch, m.base) === arch.stackReg && m.index === null) {
              if (candidateDisps.indexOf(m.disp) < 0) candidateDisps.push(m.disp);
            }
          }
        }
      }
      for (const disp of candidateDisps) {
        let sign = 0;
        let ok = true;
        const writeSites: number[] = [];
        for (const idx of unionBody) {
          const insn = insns[idx] as DecodedInsn;
          if (insn.memAccess.length !== 1) continue;
          const m = insn.memAccess[0]!;
          if (m.kind === "read" || m.base === null || archNormalizeReg(arch, m.base) !== arch.stackReg || m.index !== null) continue;
          if (m.disp < disp + 4 && m.disp + m.width > disp) {
            writeSites.push(idx);
            const st = states[idx] ?? null;
            const prevSlot = st !== null ? st.stackSlots.get(disp) : undefined;
            if (
              insn.opName === "inc" &&
              m.disp === disp &&
              (m.width === 4 || m.width === 8) &&
              prevSlot !== undefined &&
              prevSlot.width === m.width &&
              prevSlot.val.tag === "int" &&
              prevSlot.val.lo >= 0 &&
              prevSlot.val.hi <= WIDEN_CAP
            ) {
              if (sign === 0) sign = 1;
              else if (sign !== 1) { ok = false; break; }
            } else if (
              insn.opName === "dec" &&
              m.disp === disp &&
              (m.width === 4 || m.width === 8) &&
              prevSlot !== undefined &&
              prevSlot.width === m.width &&
              prevSlot.val.tag === "int" &&
              prevSlot.val.lo >= 1
            ) {
              if (sign === 0) sign = -1;
              else if (sign !== -1) { ok = false; break; }
            } else if (insn.opName === "mov" && m.disp === disp && insn.srcReg !== null && idx >= 4) {
              // Check `mov tmp, [rsp+disp]; test tmp, tmp; je exit; dec tmp; mov [rsp+disp], tmp`
              // with linear CFG dominance (no side entries bypassing `je`/`dec`) and `je` actually exiting `unionBody`!
              const sReg = archNormalizeReg(arch, insn.srcReg);
              const prevDec = insns[idx - 1];
              const prevJcc = insns[idx - 2];
              const prevTst = insns[idx - 3];
              const prevLd = insns[idx - 4];
              const p3 = cfg.pred[idx - 3] ?? [];
              const p2 = cfg.pred[idx - 2] ?? [];
              const p1 = cfg.pred[idx - 1] ?? [];
              const p0 = cfg.pred[idx] ?? [];
              const linearSeq =
                p3.length === 1 && p3[0] === idx - 4 &&
                p2.length === 1 && p2[0] === idx - 3 &&
                p1.length === 1 && p1[0] === idx - 2 &&
                p0.length === 1 && p0[0] === idx - 1;
              let jeExitsLoop = false;
              if (prevJcc !== undefined && prevJcc.branchTarget !== null) {
                let targetIdx = -1;
                for (let ti = 0; ti < insns.length; ti++) {
                  if ((insns[ti] as DecodedInsn).offset === prevJcc.branchTarget) {
                    targetIdx = ti;
                    break;
                  }
                }
                jeExitsLoop = targetIdx >= 0 && unionBody.indexOf(targetIdx) < 0;
              }
              if (
                linearSeq &&
                jeExitsLoop &&
                prevDec !== undefined && prevDec.opName === "dec" && prevDec.dstReg !== null && prevDec.dstReg === insn.srcReg && prevDec.dstSubReg === insn.srcSubReg &&
                prevJcc !== undefined && prevJcc.opClass === "jcc" && prevJcc.condition === "e" &&
                prevTst !== undefined && prevTst.opName === "test" && prevTst.dstReg !== null && prevTst.dstReg === insn.srcReg && prevTst.srcReg === insn.srcReg && prevTst.dstSubReg === insn.srcSubReg && prevTst.srcSubReg === insn.srcSubReg &&
                prevLd !== undefined && prevLd.opName === "mov" && prevLd.dstReg !== null && prevLd.dstReg === insn.srcReg && prevLd.dstSubReg === insn.srcSubReg &&
                prevLd.dstSubReg !== "high8" &&
                archNormalizeReg(arch, prevLd.dstReg) === sReg &&
                prevLd.memAccess.length === 1 && prevLd.memAccess[0]!.base !== null && archNormalizeReg(arch, prevLd.memAccess[0]!.base) === arch.stackReg && prevLd.memAccess[0]!.disp === disp &&
                prevLd.memAccess[0]!.width === m.width &&
                prevLd.opWidth === prevTst.opWidth &&
                prevTst.opWidth === prevDec.opWidth &&
                prevDec.opWidth === m.width * 8
              ) {
                if (sign === 0) sign = -1;
                else if (sign !== -1) { ok = false; break; }
              } else {
                ok = false;
                break;
              }
            } else {
              ok = false;
              break;
            }
          }
        }
        if (ok && sign !== 0 && writeSites.length > 0) {
          let domAll = true;
          for (const loop of headerLoops) {
            let oneDom = false;
            for (const wIdx of writeSites) {
              if (loop.body.indexOf(wIdx) >= 0 && dominates(cfg, wIdx, loop.back)) {
                oneDom = true;
                break;
              }
            }
            if (!oneDom) {
              domAll = false;
              break;
            }
          }
          if (domAll) {
            certified = true;
            break;
          }
        }
      }
    }

    // 5. Strictly-increasing child-index loop (`lea rcx, [r10+r10+1]; ...; mov r10, rcx` with `rcx < r9` in heapsort `sort_u64`).
    if (!certified && headerLoops.length === 1) {
      const loop = headerLoops[0]!;
      for (const reg of arch.gpr64) {
        if (reg === arch.stackReg) continue;
        const writes: number[] = [];
        for (const idx of loop.body) {
          const insn = insns[idx] as DecodedInsn;
          for (const w of insnEffectiveWrites(insn, callClobbersByOffset)) {
            if (archNormalizeReg(arch, w) === reg) writes.push(idx);
          }
        }
        if (writes.length !== 1 || !dominates(cfg, writes[0]!, loop.back)) continue;
        const wInsn = insns[writes[0]!] as DecodedInsn;
        if (wInsn.opClass === "call") continue;
        if (
          wInsn.opName === "mov" &&
          wInsn.opWidth === 64 &&
          (wInsn.dstSubReg === null || wInsn.dstSubReg === "full64") &&
          (wInsn.srcSubReg === null || wInsn.srcSubReg === "full64") &&
          wInsn.srcReg !== null &&
          wInsn.memAccess.length === 0
        ) {
          const srcReg = archNormalizeReg(arch, wInsn.srcReg);
          const hInsn = insns[loop.header] as DecodedInsn;
          // Check header 64-bit `lea srcReg, [reg + reg*1 + disp]` (`1 <= disp <= 4096`) so `2*reg + disp > reg`
          // without 32-bit wrap (`reg <= MAX_TRACKED => 2*reg + disp < 2^34 << 2^64`).
          if (
            hInsn.opName === "lea" &&
            hInsn.opWidth === 64 &&
            (hInsn.dstSubReg === null || hInsn.dstSubReg === "full64") &&
            hInsn.dstReg !== null &&
            archNormalizeReg(arch, hInsn.dstReg) === srcReg &&
            hInsn.memAccess.length === 1 &&
            hInsn.memAccess[0]!.base !== null &&
            archNormalizeReg(arch, hInsn.memAccess[0]!.base) === reg &&
            hInsn.memAccess[0]!.index !== null &&
            archNormalizeReg(arch, hInsn.memAccess[0]!.index) === reg &&
            hInsn.memAccess[0]!.scale === 1 &&
            hInsn.memAccess[0]!.disp >= 1 &&
            hInsn.memAccess[0]!.disp <= 4096
          ) {
            const hSt = states[loop.header] ?? null;
            const hRegVal = hSt !== null ? (hSt.regs[gprIdx(arch, reg)] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            let srcSurvives = hRegVal.tag === "int" && hRegVal.lo >= 0 && hRegVal.hi <= MAX_TRACKED;
            // Verify every non-header write to `srcReg` in `loop.body` is provably monotone non-decreasing
            // (either a positive step on `srcReg` or `mov srcReg, altReg` where `altReg` is `lea [srcReg + disp >= 0]`).
            const srcWrites: number[] = [];
            for (const bIdx of loop.body) {
              if (bIdx === loop.header) continue;
              const bInsn = insns[bIdx] as DecodedInsn;
              for (const w of insnEffectiveWrites(bInsn, callClobbersByOffset)) {
                if (archNormalizeReg(arch, w) === srcReg) {
                  srcWrites.push(bIdx);
                  break;
                }
              }
            }
            for (let si = 0; si < srcWrites.length && srcSurvives; si++) {
              const sIdx = srcWrites[si] as number;
              const sInsn = insns[sIdx] as DecodedInsn;
              if (catalogStepSign(arch, sInsn, states[sIdx] ?? null, srcReg) > 0) {
                continue;
              }
              if (
                srcWrites.length === 1 &&
                sInsn.opName === "mov" &&
                sInsn.opWidth === 64 &&
                (sInsn.dstSubReg === null || sInsn.dstSubReg === "full64") &&
                (sInsn.srcSubReg === null || sInsn.srcSubReg === "full64") &&
                sInsn.srcReg !== null &&
                sInsn.memAccess.length === 0
              ) {
                const altReg = archNormalizeReg(arch, sInsn.srcReg);
                if (altReg !== srcReg && altReg !== reg) {
                  const altWrites: number[] = [];
                  for (const bIdx of loop.body) {
                    const bInsn = insns[bIdx] as DecodedInsn;
                    for (const w of bInsn.writesRegs) {
                      if (archNormalizeReg(arch, w) === altReg) {
                        altWrites.push(bIdx);
                        break;
                      }
                    }
                  }
                  if (altWrites.length === 1 && dominates(cfg, altWrites[0]!, sIdx)) {
                    const aInsn = insns[altWrites[0]!] as DecodedInsn;
                    if (
                      aInsn.opName === "lea" &&
                      aInsn.opWidth === 64 &&
                      (aInsn.dstSubReg === null || aInsn.dstSubReg === "full64") &&
                      aInsn.dstReg !== null &&
                      archNormalizeReg(arch, aInsn.dstReg) === altReg &&
                      aInsn.memAccess.length === 1 &&
                      aInsn.memAccess[0]!.base !== null &&
                      archNormalizeReg(arch, aInsn.memAccess[0]!.base) === srcReg &&
                      aInsn.memAccess[0]!.index === null &&
                      aInsn.memAccess[0]!.disp >= 0 &&
                      aInsn.memAccess[0]!.disp <= 4096
                    ) {
                      continue;
                    }
                  }
                }
              }
              srcSurvives = false;
            }
            const st = states[writes[0]!] ?? null;
            const sv = st !== null ? (st.regs[gprIdx(arch, srcReg)] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (srcSurvives && sv.tag === "int" && sv.lo >= 1 && sv.hi <= MAX_TRACKED && (sv.relReg !== null || sv.symMax !== null)) {
              certified = true;
              break;
            }
          }
        }
      }
    }

    // 6. Two-register sum/gap termination measure:
    //    (a) Sum decreasing `(rA, rB)`: every path to every back-edge decrements either `rA` (with `rA >= 1`)
    //        or `rB` (with `rB >= 1`), and neither ever increases (`sort_u64` outer heapsort loop).
    //    (b) Converging two-pointer gap `rB - rA`: one back-edge increments `rA` (`rA <= rB`) and another
    //        decrements `rB` (`rB >= rA`, `bvh_build_sah` partition loop).
    if (!certified) {
      // Collect registers that only have monotone +1 or -1 steps in unionBody.
      const incRegs: string[] = [];
      const decRegs: string[] = [];
      const decRegsNonNeg: string[] = [];
      for (const reg of arch.gpr64) {
        if (reg === arch.stackReg) continue;
        let commonSign = 0;
        let ok = true;
        let allNoUnderflow = true;
        let allNoOverflow = true;
        for (const idx of unionBody) {
          const insn = insns[idx] as DecodedInsn;
          let writes = false;
          for (const w of insnEffectiveWrites(insn, callClobbersByOffset)) {
            if (archNormalizeReg(arch, w) === reg) { writes = true; break; }
          }
          if (!writes) continue;
          const st = states[idx] ?? null;
          const sign = insn.opClass === "call" ? 0 : catalogStepSign(arch, insn, st, reg);
          if (sign === 0 || st === null) { ok = false; break; }
          const bv = st.regs[gprIdx(arch, reg)] as CatRegVal;
          if (bv.tag !== "int" || bv.lo < 0 || !isFiniteHi(bv.hi) || bv.hi > MAX_TRACKED) { ok = false; break; }
          if (sign < 0) {
            const decAmt =
              insn.opName === "dec"
                ? 1
                : insn.opName === "sub" && insn.immediate !== null
                  ? insn.immediate
                  : insn.opName === "lea" && insn.memAccess.length > 0
                    ? -(insn.memAccess[0] as { disp: number }).disp
                    : 1;
            if (bv.lo < decAmt) allNoUnderflow = false;
          } else {
            const incAmt =
              insn.opName === "inc"
                ? 1
                : insn.opName === "add" && insn.srcReg === null && insn.immediate !== null
                  ? insn.immediate
                  : insn.opName === "lea" && insn.memAccess.length > 0
                    ? (insn.memAccess[0] as { disp: number }).disp
                    : MAX_TRACKED;
            const maxAllowed = insn.opWidth === 32 ? 0x7fffffff : MAX_TRACKED;
            if (bv.hi + incAmt > maxAllowed) allNoOverflow = false;
          }
          if (commonSign === 0) commonSign = sign;
          else if (commonSign !== sign) { ok = false; break; }
        }
        if (ok && commonSign === 1 && allNoOverflow) incRegs.push(reg);
        if (ok && commonSign === -1) {
          if (allNoUnderflow) {
            decRegsNonNeg.push(reg);
            decRegs.push(reg);
          }
        }
      }

      // (a) Decreasing pair (rA, rB) where every path through the loop hits a dec of rA or rB.
      if (decRegs.length >= 2) {
        outerDec: for (let i = 0; i < decRegs.length; i++) {
          for (let j = i + 1; j < decRegs.length; j++) {
            const rA = decRegs[i] as string;
            const rB = decRegs[j] as string;
            // BFS from header without crossing any write to rA or rB: if no back-edge is reachable
            // without decrementing rA or rB, then rA + rB strictly decreases on every iteration!
            const writeSet = new Set<number>();
            for (const idx of unionBody) {
              const insn = insns[idx] as DecodedInsn;
              for (const w of insn.writesRegs) {
                const wn = archNormalizeReg(arch, w);
                if (wn === rA || wn === rB) writeSet.add(idx);
              }
            }
            const visited = new Set<number>();
            const queue: number[] = [header];
            let escapesWithoutDec = false;
            while (queue.length > 0) {
              const cur = queue.pop() as number;
              if (visited.has(cur) || writeSet.has(cur)) continue;
              visited.add(cur);
              for (const loop of headerLoops) {
                if (cur === loop.back) {
                  escapesWithoutDec = true;
                  break;
                }
              }
              if (escapesWithoutDec) break;
              for (const succ of cfg.succ[cur] as number[]) {
                if (unionBody.indexOf(succ) >= 0 && succ !== header && !visited.has(succ)) {
                  queue.push(succ);
                }
              }
            }
            if (!escapesWithoutDec) {
              certified = true;
              break outerDec;
            }
          }
        }
      }

      // (b) Converging two-pointer gap (rInc, rDec) guarded by `cmp rInc, rDec; jg/ja/jge/jae exit` at header
      //     where the branch target actually exits `unionBody` and neither register can wrap.
      if (!certified && incRegs.length >= 1 && decRegsNonNeg.length >= 1) {
        const hInsn = insns[header] as DecodedInsn;
        const hNext = insns[header + 1];
        const hNextPreds = cfg.pred[header + 1] ?? [];
        let hNextExits = false;
        if (hNext !== undefined && hNext.branchTarget !== null) {
          for (let ti = 0; ti < insns.length; ti++) {
            if ((insns[ti] as DecodedInsn).offset === hNext.branchTarget) {
              hNextExits = unionBody.indexOf(ti) < 0;
              break;
            }
          }
        }
        if (
          hInsn.opName === "cmp" &&
          hInsn.memAccess.length === 0 &&
          hInsn.opWidth >= 32 &&
          hInsn.dstReg !== null &&
          hInsn.srcReg !== null &&
          hNext !== undefined &&
          hNext.opClass === "jcc" &&
          hNextPreds.length === 1 &&
          hNextPreds[0] === header &&
          hNextExits &&
          (hNext.condition === "g" || hNext.condition === "a" || hNext.condition === "ge" || hNext.condition === "ae")
        ) {
          const rInc = archNormalizeReg(arch, hInsn.dstReg);
          const rDec = archNormalizeReg(arch, hInsn.srcReg);
          if (incRegs.indexOf(rInc) >= 0 && decRegsNonNeg.indexOf(rDec) >= 0) {
            const writeSet = new Set<number>();
            for (const idx of unionBody) {
              const insn = insns[idx] as DecodedInsn;
              for (const w of insn.writesRegs) {
                const wn = archNormalizeReg(arch, w);
                if (wn === rInc || wn === rDec) writeSet.add(idx);
              }
            }
            const visited = new Set<number>();
            const queue: number[] = [header];
            let escapesWithoutStep = false;
            while (queue.length > 0) {
              const cur = queue.pop() as number;
              if (visited.has(cur) || writeSet.has(cur)) continue;
              visited.add(cur);
              for (const loop of headerLoops) {
                if (cur === loop.back) {
                  escapesWithoutStep = true;
                  break;
                }
              }
              if (escapesWithoutStep) break;
              for (const succ of cfg.succ[cur] as number[]) {
                if (unionBody.indexOf(succ) >= 0 && succ !== header && !visited.has(succ)) {
                  queue.push(succ);
                }
              }
            }
            if (!escapesWithoutStep) {
              certified = true;
            }
          }
        }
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
  rodataBytes: readonly number[] | null = null,
): CaseReport {
  if (dirPath === null) {
    return { executed: 0, skipped: 0, failed: 0, host: "", cases: [] };
  }
  // Read `tests/public.json` only when sealed in `manifest.files` (when a seal is provided)
  // and always via bounded contained regular-file read (never open FIFOs, symlinks, or oversized files).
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
  if (sealedFiles === null) {
    const resolvedCase = resolveBundleFileOnDisk(dirPath, "tests/public.json");
    if (resolvedCase === null) {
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
  }
  let effectiveRoot = rootReal;
  if (effectiveRoot === null) {
    try {
      const dirStat = lstatSync(dirPath);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        return {
          executed: 0,
          skipped: 0,
          failed: 1,
          host: "",
          cases: [{
            name: "tests/public.json",
            executed: false,
            ok: false,
            detail: "bundle directory must be a non-symlink directory",
          }],
        };
      }
      effectiveRoot = realpathSync(dirPath);
    } catch (error) {
      return {
        executed: 0,
        skipped: 0,
        failed: 1,
        host: "",
        cases: [{
          name: "tests/public.json",
          executed: false,
          ok: false,
          detail: (error as Error).message,
        }],
      };
    }
  }
  const loaded = readBundleSealedFile(dirPath, effectiveRoot, "tests/public.json");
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
  const text = loaded.data.toString("utf8");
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
  return runPublicCases(contract.id, bytes, parsed.value, contract.target, contract, rodataBytes);
}

export type VerifiedBundleSource = {
  relPath: string;
  text: string;
};

export type CatalogVerifyWithSourceResult = {
  report: CatalogVerifyReport;
  source: VerifiedBundleSource | null;
};

/**
 * Runs full fail-closed static verification of a catalog bundle directory and, when
 * verification succeeds, returns the exact in-memory source buffer that was verified
 * so callers (such as `catalog show --out`) never re-read the source file from disk.
 */
export function verifyCatalogBundleWithSource(
  dirPath: string,
  runCases: boolean = true,
  authorizedWasmFeatures?: WasmFeatureSet,
): CatalogVerifyWithSourceResult {
  const validated = validateBundleDir(dirPath);
  if (validated.ok === false) {
    return { report: fail(validated.code, validated.message, validated.id, validated.version), source: null };
  }

  if (validated.kind === "set") {
    let hasClosureFile = false;
    try {
      lstatSync(join(dirPath, CLOSURE_FILENAME));
      hasClosureFile = true;
    } catch {
      hasClosureFile = false;
    }
    if (hasClosureFile) {
      const cl = verifyClosureBundle(dirPath);
      if (!cl.ok) {
        return {
          report: fail(
            cl.code,
            cl.slot_id !== null ? `[slot ${cl.slot_id}] ${cl.message}` : cl.message,
            validated.id,
            validated.version,
          ),
          source: null,
        };
      }
      return {
        report: {
          ok: true,
          code: "ok",
          message: `verified closure ${cl.id}@${cl.version} (${String(cl.slots_verified)} slots, ${String(cl.edges_verified)} edges)`,
          id: cl.id,
          version: cl.version,
          offset: null,
          bytesHex: null,
          facts: null,
          closure: cl,
        },
        source: null,
      };
    }
  }

  const wasmResolved = resolveSealedWasmRoutinePaths(dirPath);
  if (wasmResolved.ok) {
    const wc = wasmResolved.contract;
    const wasmSourceText = wasmResolved.codeHexData.toString("utf8");
    const parsedHex = parseHexInput(wasmSourceText);
    if (parsedHex.ok === false) {
      return {
        report: fail("bad-hex", `${wasmResolved.codeHexRelPath} parse failed: ${parsedHex.error.message}`, wc.id, wc.version),
        source: null,
      };
    }
    const bytes: number[] = parsedHex.bytes;
    if (bytes.length !== wc.code_bytes) {
      return {
        report: fail(
          "catalog-digest-mismatch",
          `code is ${String(bytes.length)} bytes, contract declares ${String(wc.code_bytes)}`,
          wc.id,
          wc.version,
        ),
        source: null,
      };
    }
    const actualSha = sha256Buffer(Buffer.from(bytes));
    if (actualSha !== wc.code_sha256) {
      return {
        report: fail(
          "catalog-digest-mismatch",
          `code digest (${actualSha}) disagrees with contract.code_sha256 (${wc.code_sha256})`,
          wc.id,
          wc.version,
        ),
        source: null,
      };
    }
    const profile = wasmProfileById(wc.isa_profile);
    if (profile === null) {
      return { report: fail("contract-violation", `unknown wasm isa_profile: ${wc.isa_profile}`, wc.id, wc.version), source: null };
    }
    const effProfileRes = intersectWasmProfileWithContract(profile, wc);
    if (effProfileRes.ok === false) {
      return { report: fail("contract-violation", effProfileRes.message, wc.id, wc.version), source: null };
    }
    const effectiveProfile = effProfileRes.profile;
    const contractFeatures = contractWasmFeatures(wc);
    const callerFeatures = normalizeWasmFeatures(authorizedWasmFeatures);
    const missingFeatures: string[] = [];
    if (contractFeatures.tailCall && !callerFeatures.tailCall) missingFeatures.push("tail-call");
    if (contractFeatures.relaxedSimd && !callerFeatures.relaxedSimd) missingFeatures.push("relaxed-simd");
    if (contractFeatures.wideArithmetic && !callerFeatures.wideArithmetic) missingFeatures.push("wide-arithmetic");
    if (missingFeatures.length > 0) {
      return {
        report: fail(
          "wasm-feature-unauthorized",
          `catalog routine ${wc.id}@${wc.version} requires --wasm-features ${missingFeatures.join(",")} (declared in contract.wasm_features)`,
          wc.id,
          wc.version,
        ),
        source: null,
      };
    }
    const modVal = validateWasmModuleBytes(bytes, { profile: effectiveProfile, features: contractFeatures });
    if (modVal.ok === false) {
      return { report: fail(modVal.code, modVal.message, wc.id, wc.version), source: null };
    }
    const decodedMod = decodeWasmModule(bytes, {
      simd: effectiveProfile.simd,
      memory64: effectiveProfile.memory.addressType === "i64",
      threads: effectiveProfile.threads === true,
      features: contractFeatures,
      skipBytesHex: true,
    });
    if (decodedMod.ok === false) {
      return { report: fail(decodedMod.code, decodedMod.message, wc.id, wc.version), source: null };
    }
    const entryAbiPrecondition = deriveWasmEntryPrecondition(wc);
    const entryPreconditionsByExport = deriveWasmEntryPreconditionsByExport(wc);
    const verifyOpts: WasmModuleVerifyOptions = {
      profile: effectiveProfile,
      workerOnly: wc.worker_only,
      features: contractFeatures,
    };
    if (wc.memory.sub_regions !== undefined) {
      const subRegions: WasmMemorySubRegion[] = [];
      for (let sri = 0; sri < wc.memory.sub_regions.length; sri++) {
        const sr = wc.memory.sub_regions[sri]!;
        subRegions.push({
          name: sr.name,
          base: sr.base,
          size: sr.size,
          access: sr.access,
          memIdx: 0,
        });
      }
      verifyOpts.memorySubRegions = subRegions;
    }
    if (entryPreconditionsByExport !== null) {
      verifyOpts.entryPreconditionsByExport = entryPreconditionsByExport;
    } else {
      verifyOpts.entryAbiPrecondition = entryAbiPrecondition;
      verifyOpts.entryExportName = wc.export;
    }
    const leafVer = verifyWasmModuleLeaf(bytes, verifyOpts);
    if (leafVer.ok === false) {
      return { report: fail(leafVer.code, leafVer.message, wc.id, wc.version), source: null };
    }
    if (
      wasmFeatureList(contractFeatures).length > 0 &&
      contractFeatures.tailCall &&
      leafVer.facts?.usesTailCalls !== true
    ) {
      return {
        report: fail(
          "contract-violation",
          `contract declares wasm_features ["tail-call"] but module contains no tail-call instructions`,
          wc.id,
          wc.version,
        ),
        source: null,
      };
    }
    const contractMatch = checkWasmModuleMatchesContract(decodedMod.module, wc, leafVer.facts);
    if (contractMatch.ok === false) {
      return { report: fail("contract-violation", contractMatch.message, wc.id, wc.version), source: null };
    }
    let wasmCases: CaseReport | undefined = undefined;
    if (runCases) {
      const caseRun = runWasmPublicCases(dirPath, wasmResolved.rootReal, wasmResolved.sealedFiles, wc, bytes);
      if (caseRun.ok === false) {
        return {
          report: {
            ok: false,
            code: caseRun.code,
            message: caseRun.message,
            id: wc.id,
            version: wc.version,
            offset: null,
            bytesHex: null,
            facts: null,
            cases: caseRun.report,
          },
          source: null,
        };
      }
      wasmCases = caseRun.report;
    }
    const facts = leafVer.facts;
    return {
      report: {
        ok: true,
        code: "verified",
        message: `catalog wasm bundle ${wc.id}@${wc.version} verified (${String(bytes.length)} B)`,
        id: wc.id,
        version: wc.version,
        offset: null,
        bytesHex: null,
        facts: {
          bytes: bytes.length,
          instructions: facts !== null ? facts.instructions : 0,
          loops: facts !== null ? facts.loops : 0,
          stackBytes: 0,
          isaProfile: wc.isa_profile,
          verificationMode: wc.verification_mode,
          oracleName: leafVer.oracle.name ?? "builtin-wasm32",
        },
        cases: wasmCases,
      },
      source: { relPath: wasmResolved.codeHexRelPath, text: wasmSourceText },
    };
  }
  if (!wasmResolved.notWasm) {
    return { report: fail(wasmResolved.code, wasmResolved.message, validated.id, validated.version), source: null };
  }

  const resolved = resolveSealedRoutinePaths(dirPath);
  if (resolved.ok === false) {
    return { report: fail(resolved.code, resolved.message, validated.id, validated.version), source: null };
  }
  const contract = resolved.contract;
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  const nativeSourceText = resolved.codeHexData.toString("utf8");
  const parsedHex = parseHexInput(nativeSourceText);
  if (parsedHex.ok === false) {
    return {
      report: fail("bad-hex", `${resolved.codeHexRelPath} parse failed: ${parsedHex.error.message}`, contract.id, contract.version),
      source: null,
    };
  }
  const bytes: number[] = parsedHex.bytes;

  // Security Review Finding 2: read legacy `code.bin` ONLY when sealed in `manifest.files`
  // via the bounded contained-file reader (never open unmanifested FIFOs/oversized binaries on disk).
  if (resolved.sealedFiles.has(arch.codeBinFile)) {
    const binLoaded = readContainedRegularFile(resolved.rootReal, join(dirPath, arch.codeBinFile));
    if (binLoaded.ok === false) {
      return { report: fail("contract-violation", binLoaded.message, contract.id, contract.version), source: null };
    }
    const binBuf = binLoaded.data;
    if (binBuf.length !== bytes.length) {
      return {
        report: fail("catalog-digest-mismatch", `${arch.codeBinFile} length disagrees with ${resolved.codeHexRelPath}`, contract.id, contract.version),
        source: null,
      };
    }
    for (let i = 0; i < bytes.length; i++) {
      if ((binBuf[i] as number) !== bytes[i]) {
        return {
          report: fail("catalog-digest-mismatch", `${arch.codeBinFile} disagrees with ${resolved.codeHexRelPath} at byte ${String(i)}`, contract.id, contract.version),
          source: null,
        };
      }
    }
  }

  let rodataBytes: number[] | null = null;
  if (contract.rodata !== null && resolved.rodataHexData !== null) {
    const parsedRo = parseHexInput(resolved.rodataHexData.toString("utf8"));
    if (parsedRo.ok === false) {
      return {
        report: fail("bad-hex", `rodata.hex parse failed: ${parsedRo.error.message}`, contract.id, contract.version),
        source: null,
      };
    }
    rodataBytes = parsedRo.bytes;
  }

  const report = verifyContractBytes(
    contract,
    bytes,
    runCases ? dirPath : null,
    resolved.sealedFiles,
    resolved.rootReal,
    rodataBytes,
  );
  return {
    report,
    source: report.ok ? { relPath: resolved.codeHexRelPath, text: nativeSourceText } : null,
  };
}

/** Runs full fail-closed static verification of a catalog bundle directory against its contract. */
export function verifyCatalogBundle(
  dirPath: string,
  runCases: boolean = true,
  authorizedWasmFeatures?: WasmFeatureSet,
): CatalogVerifyReport {
  return verifyCatalogBundleWithSource(dirPath, runCases, authorizedWasmFeatures).report;
}

function catStateEqual(a: CatState, b: CatState): boolean {
  if (
    a.entryStackResidue !== b.entryStackResidue ||
    a.arenaDescWritten !== b.arenaDescWritten ||
    a.regs.length !== b.regs.length ||
    a.xmmDefined.length !== b.xmmDefined.length ||
    a.paramMin.length !== b.paramMin.length ||
    a.affineCaps.length !== b.affineCaps.length ||
    a.ineqs.length !== b.ineqs.length
  ) {
    return false;
  }
  if (!flagsEqual(a.flags, b.flags)) return false;
  if (!regAliasEqual(a.regAlias, b.regAlias)) return false;
  if (!shrByClEqual(a.shrByCl, b.shrByCl)) return false;
  if (!highZeroScanEqual(a.highZeroScan, b.highZeroScan)) return false;
  for (let i = 0; i < a.regs.length; i++) {
    if (!regValEqual(a.regs[i] as CatRegVal, b.regs[i] as CatRegVal)) return false;
  }
  for (let i = 0; i < a.xmmDefined.length; i++) {
    if (a.xmmDefined[i] !== b.xmmDefined[i]) return false;
    if (!xmmBoundEqual(a.xmmBounds[i] ?? null, b.xmmBounds[i] ?? null)) return false;
  }
  for (let i = 0; i < a.paramMin.length; i++) {
    if (a.paramMin[i] !== b.paramMin[i] || a.paramEq[i] !== b.paramEq[i]) return false;
  }
  for (let i = 0; i < a.affineCaps.length; i++) {
    if (!affineCapEqual(a.affineCaps[i]!, b.affineCaps[i]!)) return false;
  }
  for (let i = 0; i < a.ineqs.length; i++) {
    const ia = a.ineqs[i]!;
    const ib = b.ineqs[i]!;
    if (!polyEqual(ia.diff, ib.diff)) return false;
  }
  return true;
}

function spanExprEvalInCatState(
  arch: ArchDescriptor,
  state: CatState,
  expr: SpanExpr,
  varMins: ReadonlyMap<string, number>,
): {
  readonly polyMin: Poly | null;
  readonly polyMax: Poly | null;
  readonly lo: number | null;
  readonly hi: number | null;
} {
  if (expr.op === "const") {
    if (expr.value < 0) return { polyMin: null, polyMax: null, lo: null, hi: null };
    const p = polyConst(expr.value);
    return { polyMin: p, polyMax: p, lo: expr.value, hi: expr.value };
  }
  if (expr.op === "param") {
    const idx = gprIdx(arch, expr.reg);
    if (idx < 0) return { polyMin: null, polyMax: null, lo: null, hi: null };
    const rv = state.regs[idx] as CatRegVal;
    if (rv.tag !== "int" || rv.lo < 0) return { polyMin: null, polyMax: null, lo: null, hi: null };
    const lo = rv.lo;
    const hi = isFiniteHi(rv.hi) ? rv.hi : null;
    const polyMax = rv.symMax ?? rv.symExact ?? (hi !== null && hi <= MAX_TRACKED ? polyConst(hi) : null);
    const polyMin = rv.symExact ?? (lo <= MAX_TRACKED ? polyConst(lo) : null);
    return { polyMin, polyMax, lo, hi };
  }
  if (expr.op === "div_const") {
    if (expr.divisor < 1) return { polyMin: null, polyMax: null, lo: null, hi: null };
    const a = spanExprEvalInCatState(arch, state, expr.a, varMins);
    const lo = a.lo !== null ? Math.floor(a.lo / expr.divisor) : null;
    const hi = a.hi !== null ? Math.floor(a.hi / expr.divisor) : null;
    const polyMin = lo !== null && lo <= MAX_TRACKED ? polyConst(lo) : null;
    const polyMax = hi !== null && hi <= MAX_TRACKED ? polyConst(hi) : a.polyMax;
    return { polyMin, polyMax, lo, hi };
  }
  if (expr.op === "shr_const") {
    if (expr.shift < 0 || expr.shift > 52) return { polyMin: null, polyMax: null, lo: null, hi: null };
    const a = spanExprEvalInCatState(arch, state, expr.a, varMins);
    const div = Math.pow(2, expr.shift);
    const lo = a.lo !== null ? Math.floor(a.lo / div) : null;
    const hi = a.hi !== null ? Math.floor(a.hi / div) : null;
    const polyMin = lo !== null && lo <= MAX_TRACKED ? polyConst(lo) : null;
    const polyMax = hi !== null && hi <= MAX_TRACKED ? polyConst(hi) : a.polyMax;
    return { polyMin, polyMax, lo, hi };
  }
  if (expr.op === "align_up") {
    if (expr.align < 1 || (expr.align & (expr.align - 1)) !== 0) {
      return { polyMin: null, polyMax: null, lo: null, hi: null };
    }
    const a = spanExprEvalInCatState(arch, state, expr.a, varMins);
    const loShifted = a.lo !== null && Number.isSafeInteger(a.lo + (expr.align - 1)) ? a.lo + (expr.align - 1) : null;
    const hiShifted = a.hi !== null && Number.isSafeInteger(a.hi + (expr.align - 1)) ? a.hi + (expr.align - 1) : null;
    const lo = loShifted !== null ? Math.floor(loShifted / expr.align) * expr.align : null;
    const hi = hiShifted !== null && isFiniteHi(Math.floor(hiShifted / expr.align) * expr.align)
      ? Math.floor(hiShifted / expr.align) * expr.align
      : null;
    const polyMin = a.polyMin ?? (lo !== null && lo <= MAX_TRACKED ? polyConst(lo) : null);
    const polyMax =
      hi !== null && hi <= MAX_TRACKED
        ? polyConst(hi)
        : a.polyMax !== null
          ? polyAddConst(a.polyMax, expr.align - 1)
          : null;
    return { polyMin, polyMax, lo, hi };
  }
  const a = spanExprEvalInCatState(arch, state, expr.a, varMins);
  const b = spanExprEvalInCatState(arch, state, expr.b, varMins);
  if (expr.op === "min") {
    const lo = a.lo !== null && b.lo !== null ? Math.min(a.lo, b.lo) : null;
    const hi =
      a.hi !== null && b.hi !== null
        ? Math.min(a.hi, b.hi)
        : a.hi !== null
          ? a.hi
          : b.hi;
    const polyMin = lo !== null && lo <= MAX_TRACKED ? polyConst(lo) : null;
    const polyMax = hi !== null && hi <= MAX_TRACKED ? polyConst(hi) : (a.polyMax ?? b.polyMax);
    return { polyMin, polyMax, lo, hi };
  }
  if (expr.op === "max") {
    const lo =
      a.lo !== null && b.lo !== null
        ? Math.max(a.lo, b.lo)
        : a.lo !== null
          ? a.lo
          : b.lo;
    const hi = a.hi !== null && b.hi !== null ? Math.max(a.hi, b.hi) : null;
    const polyMin = lo !== null && lo <= MAX_TRACKED ? polyConst(lo) : (a.polyMin ?? b.polyMin);
    const polyMax = hi !== null && hi <= MAX_TRACKED ? polyConst(hi) : null;
    return { polyMin, polyMax, lo, hi };
  }
  if (expr.op === "add") {
    const polyMin = a.polyMin !== null && b.polyMin !== null ? polyAdd(a.polyMin, b.polyMin) : null;
    const polyMax = a.polyMax !== null && b.polyMax !== null ? polyAdd(a.polyMax, b.polyMax) : null;
    const lo = a.lo !== null && b.lo !== null && isFiniteHi(a.lo + b.lo) ? a.lo + b.lo : null;
    const hi = a.hi !== null && b.hi !== null && isFiniteHi(a.hi + b.hi) ? a.hi + b.hi : null;
    return { polyMin, polyMax, lo, hi };
  }
  if (expr.op === "sub") {
    const rawLo = a.lo !== null && b.hi !== null ? a.lo - b.hi : null;
    if (rawLo === null || rawLo < 0) {
      return { polyMin: null, polyMax: null, lo: null, hi: null };
    }
    const rawHi = a.hi !== null && b.lo !== null ? a.hi - b.lo : null;
    const candMin = a.polyMin !== null && b.polyMax !== null ? polySub(a.polyMin, b.polyMax) : null;
    const zeroPoly = polyConst(0);
    const candMinNonNeg =
      candMin !== null &&
      (polyGuaranteedNonNeg(candMin, varMins) ||
        (zeroPoly !== null && polyProvesLeq(zeroPoly, candMin, varMins, state.ineqs)));
    const polyMin = candMinNonNeg ? candMin : rawLo <= MAX_TRACKED ? polyConst(rawLo) : null;
    const polyMax = a.polyMax !== null && b.polyMin !== null ? polySub(a.polyMax, b.polyMin) : null;
    return {
      polyMin,
      polyMax,
      lo: rawLo,
      hi: rawHi !== null && rawHi >= 0 ? rawHi : null,
    };
  }
  // Full 4-corner interval multiplication for concrete bounds (failing closed on overflow or unknown sign).
  let lo: number | null = null;
  let hi: number | null = null;
  if (a.lo !== null && a.hi !== null && b.lo !== null && b.hi !== null) {
    const p1 = a.lo * b.lo;
    const p2 = a.lo * b.hi;
    const p3 = a.hi * b.lo;
    const p4 = a.hi * b.hi;
    const minP = Math.min(p1, p2, p3, p4);
    const maxP = Math.max(p1, p2, p3, p4);
    if (Number.isSafeInteger(minP) && isFiniteHi(maxP)) {
      lo = minP;
      hi = maxP;
    }
  } else if (a.lo !== null && a.lo >= 0 && b.lo !== null && b.lo >= 0) {
    const prodLo = a.lo * b.lo;
    if (Number.isSafeInteger(prodLo) && isFiniteHi(prodLo)) lo = prodLo;
    if (a.hi !== null && b.hi !== null && isFiniteHi(a.hi * b.hi)) hi = a.hi * b.hi;
  }

  // Symbolic polynomial multiplication is monotone only when both lower-bound polynomials are proved >= 0.
  const zeroPoly = polyConst(0);
  const aMinNonNeg =
    a.polyMin !== null &&
    (polyGuaranteedNonNeg(a.polyMin, varMins) ||
      (zeroPoly !== null && polyProvesLeq(zeroPoly, a.polyMin, varMins, state.ineqs)));
  const bMinNonNeg =
    b.polyMin !== null &&
    (polyGuaranteedNonNeg(b.polyMin, varMins) ||
      (zeroPoly !== null && polyProvesLeq(zeroPoly, b.polyMin, varMins, state.ineqs)));
  const polyMin =
    aMinNonNeg && bMinNonNeg
      ? polyMul(a.polyMin!, b.polyMin!)
      : lo !== null && lo >= 0 && lo <= MAX_TRACKED
        ? polyConst(lo)
        : null;
  const polyMax =
    aMinNonNeg && bMinNonNeg && a.polyMax !== null && b.polyMax !== null
      ? polyMul(a.polyMax, b.polyMax)
      : hi !== null && hi >= 0 && hi <= MAX_TRACKED
        ? polyConst(hi)
        : null;
  return { polyMin, polyMax, lo, hi };
}

function checkSelfCallPreconditions(
  arch: ArchDescriptor,
  state: CatState,
  contract: RoutineContract,
  profile: LeafProfile,
): { readonly code: string; readonly message: string } | null {
  const varMins = stateVarMins(arch, state);
  for (let pi = 0; pi < contract.abi.params.length; pi++) {
    const param = contract.abi.params[pi]!;
    if (param.kind === "f32" || param.kind === "f64" || param.kind === "vec4f") {
      if (param.finite_only === true) {
        const xIdx = xmmIdx(arch, archNormalizeReg(arch, param.reg));
        const xb = xIdx >= 0 ? (state.xmmBounds[xIdx] ?? null) : null;
        if (xb === null || !xb.nonNan) {
          return {
            code: "contract-precondition-failed",
            message: `recursive call parameter ${param.name} (${param.reg}) is not proved finite`,
          };
        }
      }
      continue;
    }
    const idx = gprIdx(arch, param.reg);
    if (idx < 0) {
      return {
        code: "contract-precondition-failed",
        message: `recursive call parameter ${param.name} (${param.reg}) names unknown register`,
      };
    }
    const val = state.regs[idx] as CatRegVal;
    if (param.kind === "int") {
      if (val.tag !== "int") {
        return {
          code: "contract-precondition-failed",
          message: `recursive call parameter ${param.name} (${param.reg}) has no proven integer bound`,
        };
      }
      if (val.lo < param.min) {
        return {
          code: "contract-precondition-failed",
          message: `recursive call parameter ${param.name} (${param.reg}) lower bound ${String(val.lo)} is below ${String(param.min)}`,
        };
      }
      if (!isWideU64Param(param.width, param.max)) {
        const maxAllowed = Math.min(limitValue(param.max, profile), widthMax(param.width));
        if (!isFiniteHi(val.hi) || val.hi > maxAllowed) {
          return {
            code: "contract-precondition-failed",
            message: `recursive call parameter ${param.name} (${param.reg}) upper bound ${String(val.hi)} exceeds ${String(maxAllowed)}`,
          };
        }
      }
      continue;
    }

    // ptr or struct_ptr
    if (param.kind !== "ptr" && param.kind !== "struct_ptr") {
      continue;
    }
    if (val.tag !== "ptr") {
      return {
        code: "contract-precondition-failed",
        message: `recursive call pointer parameter ${param.name} (${param.reg}) is not a proven pointer`,
      };
    }
    if (!param.nullable && val.nullable) {
      return {
        code: "contract-precondition-failed",
        message: `recursive call pointer parameter ${param.name} (${param.reg}) may be null`,
      };
    }
    if (param.kind === "struct_ptr" && val.structType !== param.struct_type) {
      return {
        code: "contract-precondition-failed",
        message: `recursive call struct_ptr parameter ${param.name} (${param.reg}) expects ${param.struct_type}`,
      };
    }
    if (param.access === "readwrite" && val.access !== "readwrite") {
      return {
        code: "contract-precondition-failed",
        message: `recursive call pointer parameter ${param.name} (${param.reg}) requires readwrite access`,
      };
    }
    if (param.access === "write" && val.access === "read") {
      return {
        code: "contract-precondition-failed",
        message: `recursive call pointer parameter ${param.name} (${param.reg}) requires writable access`,
      };
    }
    if (param.access === "read" && val.access === "write") {
      return {
        code: "contract-precondition-failed",
        message: `recursive call pointer parameter ${param.name} (${param.reg}) requires readable access`,
      };
    }
    for (let ri = 0; ri < val.regions.length; ri++) {
      if ((param.regions as readonly string[]).indexOf(val.regions[ri]!) < 0) {
        return {
          code: "contract-precondition-failed",
          message: `recursive call pointer parameter ${param.name} (${param.reg}) points to disallowed region ${val.regions[ri]!}`,
        };
      }
    }
    const effAlign = Math.max(val.absAlign, gcdAlign(val.baseAlign, val.offAlign));
    if (effAlign < param.align) {
      return {
        code: "contract-precondition-failed",
        message: `recursive call pointer parameter ${param.name} (${param.reg}) alignment ${String(effAlign)} is below required ${String(param.align)}`,
      };
    }
    if (val.offLo === null || val.offLo < 0) {
      return {
        code: "contract-precondition-failed",
        message: `recursive call pointer parameter ${param.name} (${param.reg}) has unproved negative or unknown offset`,
      };
    }
    const req = spanExprEvalInCatState(arch, state, param.span_bytes, varMins);
    let spanOk = false;
    if (val.fixedSpan !== null && val.offHi !== null && req.hi !== null && val.offHi + req.hi <= val.fixedSpan) {
      spanOk = true;
    }
    if (!spanOk && val.spanPoly !== null && req.polyMax !== null) {
      const basePolys = ptrOffsetMaxPolys(arch, state, val);
      for (let bi = 0; bi < basePolys.length; bi++) {
        const endPoly = polyAdd(basePolys[bi]!, req.polyMax);
        if (endPoly !== null && polyProvesLeq(endPoly, val.spanPoly, varMins, state.ineqs)) {
          spanOk = true;
          break;
        }
      }
    }
    if (!spanOk) {
      return {
        code: "contract-precondition-failed",
        message: `recursive call pointer parameter ${param.name} (${param.reg}) cannot prove required span_bytes fits in remaining region`,
      };
    }
  }

  // Disjointness preconditions for declared `disjoint_pairs`.
  for (let di = 0; di < contract.memory.disjoint_pairs.length; di++) {
    const pair = contract.memory.disjoint_pairs[di]!;
    const idxA = gprIdx(arch, pair[0]);
    const idxB = gprIdx(arch, pair[1]);
    const valA = idxA >= 0 ? (state.regs[idxA] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    const valB = idxB >= 0 ? (state.regs[idxB] as CatRegVal) : ({ tag: "other" } as CatRegVal);
    if (valA.tag !== "ptr" || valB.tag !== "ptr") {
      return {
        code: "aliasing-unproven",
        message: `recursive call cannot prove disjointness of (${pair[0]}, ${pair[1]})`,
      };
    }
    let disjoint = false;
    if (valA.paramReg !== valB.paramReg) {
      for (let dj = 0; dj < contract.memory.disjoint_pairs.length; dj++) {
        const dp = contract.memory.disjoint_pairs[dj]!;
        if ((dp[0] === valA.paramReg && dp[1] === valB.paramReg) || (dp[0] === valB.paramReg && dp[1] === valA.paramReg)) {
          disjoint = true;
          break;
        }
      }
      if (!disjoint) {
        let sharedRegion = false;
        for (let ra = 0; ra < valA.regions.length; ra++) {
          if (valB.regions.indexOf(valA.regions[ra]!) >= 0) {
            sharedRegion = true;
            break;
          }
        }
        if (!sharedRegion) disjoint = true;
      }
    }
    if (!disjoint) {
      return {
        code: "aliasing-unproven",
        message: `recursive call cannot prove (${pair[0]}, ${pair[1]}) are disjoint`,
      };
    }
  }
  return null;
}

function invalidateRedZoneStackSlots(state: CatState): void {
  const kept = new Map<number, StackSlotVal>();
  for (const [d, s] of state.stackSlots.entries()) {
    if (d >= 0) kept.set(d, s);
  }
  state.stackSlots = kept;
  state.condSlots = [];
  for (let ri = 0; ri < state.regs.length; ri++) {
    const rv = state.regs[ri] as CatRegVal;
    if (rv.tag === "int" && rv.fromStackDisp !== null) rv.fromStackDisp = null;
  }
}

function applySelfCallState(
  arch: ArchDescriptor,
  state: CatState,
  contract: RoutineContract,
  profile: LeafProfile,
): CatState {
  const next = copyState(state);
  invalidateRedZoneStackSlots(next);
  if (contract.memory.side_effect_class !== "pure") {
    next.arenaDescWritten = true;
  }
  const clobberGprs: string[] = [];
  for (let i = 0; i < contract.abi.clobbers.length; i++) {
    const c = archNormalizeReg(arch, contract.abi.clobbers[i]!);
    if (c === "flags") {
      next.flags = null;
    } else if (arch.gpr64.indexOf(c) >= 0) {
      if (clobberGprs.indexOf(c) < 0) clobberGprs.push(c);
    } else {
      const xIdx = xmmIdx(arch, c);
      if (xIdx >= 0) next.xmmBounds[xIdx] = null;
    }
  }
  if (arch.id === "linux-aarch64" && clobberGprs.indexOf("x30") < 0) {
    clobberGprs.push("x30");
  }
  for (let i = 0; i < clobberGprs.length; i++) {
    const r = clobberGprs[i]!;
    const rIdx = gprIdx(arch, r);
    if (rIdx >= 0) {
      writeGpr(arch, next, r, null, { tag: "other" });
      invalidateFlagsOnRegWrite(arch, next, r);
      clearZeroScanFactsForReg(next, r);
      purgeSymVars(next, "R_" + r + "_", true);
      clearCandPow2(next, r);
      clearRatioIdRefs(next, 0x40000 + rIdx);
      clearGeomShiftReg(next, r, false);
    }
  }
  const keptCaps: AffineCap[] = [];
  for (let i = 0; i < next.affineCaps.length; i++) {
    const cap = next.affineCaps[i]!;
    if (cap.kind === "linear" || cap.kind === "linearLo") {
      if (clobberGprs.indexOf(cap.regA) < 0 && clobberGprs.indexOf(cap.regB) < 0) keptCaps.push(cap);
    } else {
      if (
        clobberGprs.indexOf(cap.countReg) < 0 &&
        clobberGprs.indexOf(cap.valReg) < 0 &&
        (cap.outerReg === null || clobberGprs.indexOf(cap.outerReg) < 0)
      ) {
        keptCaps.push(cap);
      }
    }
  }
  next.affineCaps = keptCaps;
  for (let ri = 0; ri < next.regs.length; ri++) {
    const rv = next.regs[ri] as CatRegVal;
    const cleaned = dropPtrWalksForRegs(rv, clobberGprs);
    if (cleaned !== rv) next.regs[ri] = cleaned;
  }
  dropNonRegPtrWalks(next, clobberGprs);

  for (let i = 0; i < contract.abi.returns.length; i++) {
    const ret = contract.abi.returns[i]!;
    if (ret.kind === "int") {
      const retMax = isWideU64Param(ret.width, ret.max)
        ? UNBOUNDED_HI
        : Math.min(limitValue(ret.max, profile), widthMax(ret.width));
      writeGpr(arch, next, ret.reg, null, mkInt(ret.min, retMax));
    } else if (ret.kind === "f32" || ret.kind === "f64" || ret.kind === "vec4f") {
      const xIdx = xmmIdx(arch, archNormalizeReg(arch, ret.reg));
      if (xIdx >= 0) {
        next.xmmDefined[xIdx] = true;
        next.xmmBounds[xIdx] =
          ret.finite_only === true ? { lo: Number.NEGATIVE_INFINITY, hi: Number.POSITIVE_INFINITY, nonNan: true, symMax: null } : null;
      }
    } else if (ret.kind === "ptr_alias") {
      const srcIdx = gprIdx(arch, ret.same_as_param);
      const srcVal = srcIdx >= 0 ? copyRegVal(state.regs[srcIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
      writeGpr(arch, next, ret.reg, null, srcVal);
    }
  }
  return next;
}

function buildCallClobbersMapForSubroutine(
  arch: ArchDescriptor,
  sub: IntraSubroutine,
  part: IntraBundlePartition,
  contract: RoutineContract,
): Map<number, readonly string[]> {
  const out = new Map<number, readonly string[]>();
  for (let i = 0; i < sub.insns.length; i++) {
    const insn = sub.insns[i]!;
    if (insn.opClass !== "call" || insn.branchTarget === null) continue;
    const regs = new Set<string>();
    for (let w = 0; w < insn.writesRegs.length; w++) {
      regs.add(archNormalizeReg(arch, insn.writesRegs[w]!));
    }
    if (insn.branchTarget === 0) {
      for (let c = 0; c < contract.abi.clobbers.length; c++) {
        regs.add(archNormalizeReg(arch, contract.abi.clobbers[c]!));
      }
      for (let r = 0; r < contract.abi.returns.length; r++) {
        regs.add(archNormalizeReg(arch, contract.abi.returns[r]!.reg));
      }
    } else {
      const written = part.helperWrittenGprs.get(insn.branchTarget);
      if (written !== undefined) {
        for (let w = 0; w < written.length; w++) regs.add(written[w]!);
      }
    }
    out.set(insn.offset, Array.from(regs));
  }
  return out;
}

function runCatalogHelperSubroutine(
  arch: ArchDescriptor,
  sub: IntraSubroutine,
  cfg: Cfg,
  entryState: CatState,
  contract: RoutineContract,
  maxStack: number,
  aux: VerifyAux,
  checkMemAndRet: boolean,
  lengthParamIndices: readonly number[],
  paramMax: readonly number[],
  contractParamMin: readonly number[],
):
  | { readonly ok: true; readonly retState: CatState; readonly peakStack: number; readonly loops: number }
  | { readonly ok: false; readonly code: string; readonly message: string; readonly insn: DecodedInsn | null } {
  const insns = sub.insns;
  const indexOf = sub.indexOf;
  const isBackEdge = (from: number, to: number): boolean => {
    for (const loop of cfg.loops) {
      if (loop.back === from && loop.header === to) return true;
    }
    return false;
  };

  const states: (CatState | null)[] = new Array<CatState | null>(insns.length).fill(null);
  const rpoRank = new Int32Array(cfg.n);
  for (let k = 0; k < cfg.rpo.length; k++) {
    rpoRank[cfg.rpo[k] as number] = k;
  }
  const heap = new Int32Array(cfg.n);
  const inWork = new Uint8Array(cfg.n);
  let heapSize = 0;

  const pushWork = (node: number): void => {
    const rank = rpoRank[node] as number;
    if (inWork[rank] !== 0) return;
    inWork[rank] = 1;
    let pos = heapSize;
    heapSize += 1;
    while (pos > 0) {
      const parent = (pos - 1) >> 1;
      const parentRank = heap[parent] as number;
      if (parentRank <= rank) break;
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
        if (left >= heapSize) break;
        const right = left + 1;
        let child = left;
        let childRank = heap[left] as number;
        if (right < heapSize && (heap[right] as number) < childRank) {
          child = right;
          childRank = heap[right] as number;
        }
        if (last <= childRank) break;
        heap[pos] = childRank;
        pos = child;
      }
      heap[pos] = last;
    }
    return cfg.rpo[topRank] as number;
  };

  const deliver = (from: number, succ: number, incomingRaw: CatState): { code: string; message: string; insn: DecodedInsn } | null => {
    const incoming = normalizeCatState(arch, incomingRaw, lengthParamIndices, paramMax);
    const prev = states[succ];
    if (prev === null || prev === undefined) {
      states[succ] = incoming;
      pushWork(succ);
      return null;
    }
    const back = isBackEdge(from, succ);
    const joined = joinStates(arch, prev, incoming, back, aux.thresholds, contractParamMin);
    if (joined.ok === false) {
      return { code: "stack-imbalance", message: joined.message, insn: insns[succ] as DecodedInsn };
    }
    const normalized = normalizeCatState(arch, joined.state, lengthParamIndices, paramMax);
    if (joined.changed) {
      states[succ] = normalized;
      pushWork(succ);
    }
    return null;
  };

  states[0] = normalizeCatState(arch, entryState, lengthParamIndices, paramMax);
  pushWork(0);

  let peakStack = 0;
  let steps = 0;
  const maxSteps = insns.length * 128 + 512;
  while (heapSize > 0) {
    steps += 1;
    if (steps > maxSteps) {
      return { ok: false, code: "analysis-limit", message: `fixed-point analysis did not converge in internal helper 0x${sub.entryOffset.toString(16)}`, insn: insns[0] ?? null };
    }
    const idx = popWork();
    const state = states[idx];
    if (state === null || state === undefined) continue;
    const insn = insns[idx] as DecodedInsn;
    const stepped = stepCatalogInsn(state, insn, contract, maxStack, arch, aux, idx, false);
    if (stepped.ok === false) {
      return { ok: false, code: stepped.code, message: stepped.message, insn };
    }
    const usedStack = stepped.state.pushed.length * arch.slotBytes + stepped.state.frameBytes;
    if (usedStack > peakStack) peakStack = usedStack;

    if (insn.opClass === "jcc" && insn.condition !== null) {
      const fallIdx = !insn.terminates && idx + 1 < insns.length ? idx + 1 : -1;
      const targetIdx = insn.branchTarget !== null ? (indexOf.get(insn.branchTarget) ?? -1) : -1;
      if (fallIdx >= 0 && fallIdx === targetIdx) {
        const problem = deliver(idx, fallIdx, stepped.state);
        if (problem !== null) return { ok: false, ...problem };
      } else {
        const taken = refineCatalogInsnBranch(arch, stepped.state, insn, true, aux, idx);
        const fall = refineCatalogInsnBranch(arch, stepped.state, insn, false, aux, idx);
        if (targetIdx >= 0 && taken !== null) {
          const problem = deliver(idx, targetIdx, taken);
          if (problem !== null) return { ok: false, ...problem };
        }
        if (fallIdx >= 0 && fall !== null) {
          const problem = deliver(idx, fallIdx, fall);
          if (problem !== null) return { ok: false, ...problem };
        }
      }
      continue;
    }

    for (const succ of cfg.succ[idx] as number[]) {
      const problem = deliver(idx, succ, stepped.state);
      if (problem !== null) return { ok: false, ...problem };
    }
  }

  // Descending narrowing passes (same RPO strategy as main).
  const loopHeaderSet = new Set<number>();
  for (const loop of cfg.loops) loopHeaderSet.add(loop.header);
  for (let pass = 0; pass < 4; pass++) {
    const narrowed: (CatState | null)[] = new Array<CatState | null>(insns.length).fill(null);
    narrowed[0] = normalizeCatState(arch, entryState, lengthParamIndices, paramMax);
    const pushNarrow = (succ: number, incomingRaw: CatState): void => {
      const incoming = normalizeCatState(arch, incomingRaw, lengthParamIndices, paramMax);
      const prev = narrowed[succ];
      if (prev === null || prev === undefined) {
        narrowed[succ] = incoming;
        return;
      }
      const joined = joinStates(arch, prev, incoming, false, aux.thresholds, contractParamMin);
      if (joined.ok) {
        narrowed[succ] = normalizeCatState(arch, joined.state, lengthParamIndices, paramMax);
      }
    };
    for (let k = 0; k < cfg.rpo.length; k++) {
      const idx = cfg.rpo[k] as number;
      const st = loopHeaderSet.has(idx) ? states[idx] : (narrowed[idx] ?? states[idx]);
      if (st === null || st === undefined) continue;
      const insn = insns[idx] as DecodedInsn;
      const stepped = stepCatalogInsn(st, insn, contract, maxStack, arch, aux, idx, false);
      if (stepped.ok === false) continue;
      if (insn.opClass === "jcc" && insn.condition !== null) {
        const fallIdx = !insn.terminates && idx + 1 < insns.length ? idx + 1 : -1;
        const targetIdx = insn.branchTarget !== null ? (indexOf.get(insn.branchTarget) ?? -1) : -1;
        if (fallIdx >= 0 && fallIdx === targetIdx) {
          pushNarrow(fallIdx, stepped.state);
        } else {
          const taken = refineCatalogInsnBranch(arch, stepped.state, insn, true, aux, idx);
          const fall = refineCatalogInsnBranch(arch, stepped.state, insn, false, aux, idx);
          if (targetIdx >= 0 && taken !== null) pushNarrow(targetIdx, taken);
          if (fallIdx >= 0 && fall !== null) pushNarrow(fallIdx, fall);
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
        if (prevSt === null || prevSt === undefined || !catStateEqual(prevSt, nextSt)) {
          states[idx] = nextSt;
          anyChanged = true;
        }
      }
    }
    if (!anyChanged) break;
  }

  // Seed pruned CFG blocks so no instruction in the helper is skipped.
  const prunedStates: (CatState | null)[] = new Array<CatState | null>(insns.length).fill(null);
  const prunedQueue: number[] = [];
  for (let u = 0; u < insns.length; u++) {
    const uSt = states[u];
    if (uSt === null || uSt === undefined) continue;
    const succs = cfg.succ[u] ?? [];
    for (let si = 0; si < succs.length; si++) {
      const v = succs[si]!;
      if (states[v] === null || states[v] === undefined) {
        const seeded = copyState(uSt);
        seeded.flags = null;
        const prevPruned = prunedStates[v] ?? null;
        if (prevPruned === null) {
          prunedStates[v] = seeded;
          prunedQueue.push(v);
        } else {
          const joined = joinStates(arch, prevPruned, seeded, false);
          if (joined.ok === false) {
            return { ok: false, code: "stack-mismatch", message: joined.message, insn: insns[v] as DecodedInsn };
          }
          prunedStates[v] = joined.state;
        }
      }
    }
  }
  for (let qi = 0; qi < prunedQueue.length && qi < insns.length * 8 + 64; qi++) {
    const u = prunedQueue[qi]!;
    const uSt = prunedStates[u] ?? null;
    if (uSt === null) continue;
    const stepped = stepCatalogInsn(uSt, insns[u] as DecodedInsn, contract, maxStack, arch, aux, u, false);
    if (stepped.ok === false) continue;
    const succs = cfg.succ[u] ?? [];
    for (let si = 0; si < succs.length; si++) {
      const v = succs[si]!;
      if (states[v] !== null && states[v] !== undefined) continue;
      const prevPruned = prunedStates[v] ?? null;
      if (prevPruned === null) {
        prunedStates[v] = copyState(stepped.state);
        prunedQueue.push(v);
      } else {
        const joined = joinStates(arch, prevPruned, stepped.state, false);
        if (joined.ok === false) {
          return { ok: false, code: "stack-mismatch", message: joined.message, insn: insns[v] as DecodedInsn };
        }
        if (joined.changed) {
          prunedStates[v] = joined.state;
          prunedQueue.push(v);
        }
      }
    }
  }

  let joinedRet: CatState | null = null;
  for (let idx = 0; idx < insns.length; idx++) {
    const insn = insns[idx] as DecodedInsn;
    const st = states[idx] ?? prunedStates[idx];
    if (st === null || st === undefined) {
      if (insn.opClass === "nop") continue;
      return {
        ok: false,
        code: "unreachable-instruction",
        message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} in internal helper has no reached dataflow state`,
        insn,
      };
    }
    const checked = stepCatalogInsn(st, insn, contract, maxStack, arch, aux, idx, checkMemAndRet);
    if (checked.ok === false) {
      return { ok: false, code: checked.code, message: checked.message, insn };
    }
    const used = checked.state.pushed.length * arch.slotBytes + checked.state.frameBytes;
    if (used > peakStack) peakStack = used;
    if (insn.opClass === "ret") {
      if (joinedRet === null) {
        joinedRet = copyState(checked.state);
      } else {
        const j = joinStates(arch, joinedRet, checked.state, false, aux.thresholds, contractParamMin);
        if (j.ok === false) {
          return { ok: false, code: "stack-imbalance", message: j.message, insn };
        }
        joinedRet = j.state;
      }
    }
  }

  if (joinedRet === null) {
    return {
      ok: false,
      code: "non-monotone-back-edge",
      message: `internal helper at 0x${sub.entryOffset.toString(16)} has no reachable ret instruction`,
      insn: insns[0] ?? null,
    };
  }

  if (checkMemAndRet && aux.intra !== null && aux.intra !== undefined) {
    const callClobbers = buildCallClobbersMapForSubroutine(arch, sub, aux.intra.partition, contract);
    const loopRes = checkLoops(arch, insns, cfg, states, contract, aux, callClobbers);
    if (loopRes.ok === false) {
      return { ok: false, code: loopRes.code, message: loopRes.message, insn: loopRes.insn };
    }
    // Fold nested helper peak stack tracked inside `aux.intra` into this helper's peak stack.
    for (let i = 0; i < insns.length; i++) {
      const ci = insns[i]!;
      if (ci.opClass !== "call" || ci.branchTarget === null || ci.branchTarget <= 0) continue;
      const cs = states[i] ?? prunedStates[i];
      if (cs === null || cs === undefined) continue;
      const callActive = cs.pushed.length * arch.slotBytes + cs.frameBytes;
      const nestedPeak = aux.intra.helperMaxStack.get(ci.branchTarget) ?? 0;
      const totalAtNested = callActive + arch.callReturnPushBytes + nestedPeak;
      if (totalAtNested > peakStack) peakStack = totalAtNested;
    }
  }

  return { ok: true, retState: joinedRet, peakStack, loops: cfg.loops.length };
}

function stepCatalogCall(
  state: CatState,
  insn: DecodedInsn,
  contract: RoutineContract,
  maxStack: number,
  arch: ArchDescriptor,
  aux: VerifyAux,
  checkMemAndRet: boolean,
): { ok: true; state: CatState } | { ok: false; code: string; message: string } {
  const intra = aux.intra ?? null;
  if (intra === null || insn.branchTarget === null) {
    return {
      ok: false,
      code: "external-call-not-allowed",
      message: "catalog bundles must not contain external call instructions",
    };
  }

  // On AArch64, `bl` overwrites `x30`: require it to be saved on stack (or declared clobbered in main).
  if (arch.id === "linux-aarch64") {
    if (intra.isHelper) {
      if (!isSavedOnStack(state, "$lr")) {
        return {
          ok: false,
          code: "stack-imbalance",
          message: "internal helper executes bl without saving return link register x30 on the stack",
        };
      }
    } else {
      if (contract.abi.clobbers.indexOf("x30") < 0 && !isSavedOnStack(state, "x30", intra.callerSavedRegs)) {
        return {
          ok: false,
          code: "clobber-violation",
          message: "bl clobbers x30, which contract declares in abi.preserves without saving it on the stack",
        };
      }
    }
  }

  const callerActiveStack = state.pushed.length * arch.slotBytes + state.frameBytes;
  const budgetCap = Math.min(contract.abi.stack_bytes, maxStack);
  const callerUsedAtCall = callerActiveStack + arch.callReturnPushBytes;
  if (callerUsedAtCall > budgetCap) {
    return {
      ok: false,
      code: "stack-imbalance",
      message: `call at 0x${insn.offset.toString(16)} pushes stack to ${String(callerUsedAtCall)} B (limit ${String(budgetCap)} B)`,
    };
  }
  if (callerUsedAtCall > intra.peakStack) {
    intra.peakStack = callerUsedAtCall;
  }

  // Direct self-recursion (`call 0` / `bl 0`) — termination & cumulative stack certified by `verifyBoundedRecursion`.
  if (insn.branchTarget === 0) {
    if (intra.isHelper) {
      return {
        ok: false,
        code: "call-cycle",
        message: "internal helper may not call entry offset 0",
      };
    }
    if (contract.abi.stack_align === 16) {
      if (state.entryStackResidue !== "mod16_0" && state.entryStackResidue !== "mod16_8") {
        return {
          ok: false,
          code: "stack-imbalance",
          message: `recursive call requires 16-byte stack alignment before call, which unknown entry residue ${state.entryStackResidue} does not guarantee`,
        };
      }
      const entryResBits = state.entryStackResidue === "mod16_8" ? 8 : 0;
      const preCallResidue = (((entryResBits - callerActiveStack) % 16) + 16) % 16;
      if (preCallResidue !== 0) {
        return {
          ok: false,
          code: "stack-imbalance",
          message: `recursive call requires 16-byte stack alignment before call (${arch.stackReg} is ${String(preCallResidue)} B past 16-byte boundary)`,
        };
      }
    }
    if (checkMemAndRet) {
      const preErr = checkSelfCallPreconditions(arch, state, contract, intra.profile);
      if (preErr !== null) {
        return { ok: false, code: preErr.code, message: preErr.message };
      }
    }
    return { ok: true, state: applySelfCallState(arch, state, contract, intra.profile) };
  }

  // Internal DAG helper call (`H > 0`).
  const hOff = insn.branchTarget;
  const helperSub = intra.partition.helpers.get(hOff);
  const helperCfg = intra.helperCfgs.get(hOff);
  if (helperSub === undefined || helperCfg === undefined) {
    return {
      ok: false,
      code: "entry-into-interior",
      message: `intra-bundle call target 0x${hOff.toString(16)} is not a verified internal helper`,
    };
  }

  const subBudget = budgetCap - callerUsedAtCall;
  const hEntryResidue = calleeEntryStackResidue(state.entryStackResidue, callerActiveStack, arch.callReturnPushBytes);

  const hEntryState = copyState(state);
  hEntryState.pushed = [];
  hEntryState.frameBytes = 0;
  hEntryState.stackSlots = new Map<number, StackSlotVal>();
  hEntryState.condSlots = [];
  hEntryState.entryStackResidue = hEntryResidue;
  for (let ri = 0; ri < hEntryState.regs.length; ri++) {
    const rv = hEntryState.regs[ri] as CatRegVal;
    if (rv.tag === "int" && rv.fromStackDisp !== null) rv.fromStackDisp = null;
  }
  if (arch.id === "linux-aarch64") {
    const lrIdx = gprIdx(arch, "x30");
    if (lrIdx >= 0) hEntryState.regs[lrIdx] = { tag: "saved", origReg: "$lr" };
  }

  const nextCallerSaved = collectSavedRegs(state, intra.callerSavedRegs);
  const callerSavedKey = Array.from(nextCallerSaved).sort().join(",");

  let cachedRes: HelperEvalCacheEntry["result"] | null = null;
  const bucket = intra.helperCache.get(hOff);
  if (bucket !== undefined) {
    for (let i = 0; i < bucket.length; i++) {
      const entry = bucket[i]!;
      if (
        entry.checkMemAndRet === checkMemAndRet &&
        entry.maxStack === subBudget &&
        entry.callerSavedKey === callerSavedKey &&
        catStateEqual(entry.entryState, hEntryState)
      ) {
        cachedRes = entry.result;
        break;
      }
    }
  }

  let res: HelperEvalCacheEntry["result"];
  if (cachedRes !== null) {
    res = cachedRes;
  } else {
    intra.evalCount += 1;
    if (intra.evalCount > MAX_INTRA_HELPER_EVALS) {
      return {
        ok: false,
        code: "analysis-limit",
        message: `intra-bundle helper evaluation exceeded ${String(MAX_INTRA_HELPER_EVALS)}-call deterministic budget`,
      };
    }
    const childAux: VerifyAux = {
      thresholds: aux.thresholds,
      intra: {
        ...intra,
        isHelper: true,
        callerSavedRegs: nextCallerSaved,
      },
    };
    const lengthParamIndices: number[] = [];
    const paramMax: number[] = [];
    const contractParamMin: number[] = [];
    for (let i = 0; i < arch.gprCount; i++) paramMax.push(MAX_TRACKED);
    for (let i = 0; i < 16; i++) contractParamMin.push(0);
    for (const param of contract.abi.params) {
      if (param.kind === "int" && param.min >= 0) {
        const pIdx = gprIdx(arch, param.reg);
        if (pIdx >= 0) {
          contractParamMin[pIdx] = param.min;
          if (isWideU64Param(param.width, param.max)) {
            paramMax[pIdx] = Number.MAX_SAFE_INTEGER;
          } else {
            const declared = limitValue(param.max, intra.profile);
            const clamp = widthMax(param.width);
            paramMax[pIdx] = declared < clamp ? declared : clamp;
          }
        }
      }
      if (param.kind === "ptr" || param.kind === "struct_ptr") {
        const span = parseSpanSpec(param.span_bytes, new Map<string, number>());
        if (span.spanParamReg !== null) {
          const pIdx = gprIdx(arch, span.spanParamReg);
          if (pIdx >= 0 && lengthParamIndices.indexOf(pIdx) < 0) lengthParamIndices.push(pIdx);
        }
      }
    }
    res = runCatalogHelperSubroutine(
      arch,
      helperSub,
      helperCfg,
      hEntryState,
      contract,
      subBudget,
      childAux,
      checkMemAndRet,
      lengthParamIndices,
      paramMax,
      contractParamMin,
    );
    // Sync mutable eval counter & global peak stack back from childAux.intra.
    intra.evalCount = childAux.intra!.evalCount;
    if (childAux.intra!.peakStack > intra.peakStack) intra.peakStack = childAux.intra!.peakStack;

    const list = bucket ?? [];
    if (list.length < 32) {
      list.push({
        entryState: copyState(hEntryState),
        checkMemAndRet,
        maxStack: subBudget,
        callerSavedKey,
        result: res,
      });
      intra.helperCache.set(hOff, list);
    }
  }

  if (res.ok === false) {
    return { ok: false, code: res.code, message: res.message };
  }

  const prevHelperPeak = intra.helperMaxStack.get(hOff) ?? 0;
  if (res.peakStack > prevHelperPeak) intra.helperMaxStack.set(hOff, res.peakStack);
  const prevHelperLoops = intra.helperMaxLoops.get(hOff) ?? 0;
  if (res.loops > prevHelperLoops) intra.helperMaxLoops.set(hOff, res.loops);
  if (checkMemAndRet) intra.helperVerifiedChecked.add(hOff);

  const totalAtCall = callerUsedAtCall + res.peakStack;
  if (totalAtCall > budgetCap) {
    return {
      ok: false,
      code: "stack-imbalance",
      message: `call to internal helper 0x${hOff.toString(16)} requires ${String(totalAtCall)} B stack (limit ${String(budgetCap)} B)`,
    };
  }
  if (totalAtCall > intra.peakStack) {
    intra.peakStack = totalAtCall;
  }

  // Restore caller's local frame on top of helper's returned register/memory state, invalidating red zone.
  const post = copyState(res.retState);
  post.pushed = state.pushed.map((s) => ({ reg: s.reg, val: copyRegVal(s.val) }));
  post.frameBytes = state.frameBytes;
  post.entryStackResidue = state.entryStackResidue;
  post.stackSlots = new Map<number, StackSlotVal>();
  for (const [d, s] of state.stackSlots.entries()) {
    if (d >= 0) post.stackSlots.set(d, { width: s.width, val: copyRegVal(s.val) });
  }
  post.condSlots = [];
  for (let ri = 0; ri < post.regs.length; ri++) {
    const rv = post.regs[ri] as CatRegVal;
    if (rv.tag === "int" && rv.fromStackDisp !== null) rv.fromStackDisp = null;
  }
  if (arch.id === "linux-aarch64") {
    const lrIdx = gprIdx(arch, "x30");
    if (lrIdx >= 0) post.regs[lrIdx] = { tag: "other" };
  }
  return { ok: true, state: post };
}

function catStateToRecursionFlowState(st: CatState, arch: ArchDescriptor): FlowState {
  const regs: RegVal[] = new Array<RegVal>(arch.gprCount);
  for (let r = 0; r < arch.gprCount; r++) {
    const rv = st.regs[r] as CatRegVal | undefined;
    if (rv !== undefined && rv.tag === "int" && rv.lo >= -MAX_TRACKED && isFiniteHi(rv.hi) && rv.hi <= MAX_TRACKED) {
      regs[r] = intVal(rv.lo, rv.hi, null, null);
    } else {
      regs[r] = topVal();
    }
  }
  const regLeq: RegBound[] = [];
  const varMins = stateVarMins(arch, st);
  for (let i = 0; i < arch.gprCount; i++) {
    const ri = st.regs[i] as CatRegVal | undefined;
    if (ri === undefined || ri.tag !== "int") continue;
    for (let j = 0; j < arch.gprCount; j++) {
      if (i === j) continue;
      const rj = st.regs[j] as CatRegVal | undefined;
      if (rj === undefined || rj.tag !== "int") continue;
      let bestOffset: number | null = null;
      // Exact parameter identity: `v(i) <= param(P) + relMaxOff` and `v(j) == param(P)` => `v(i) + (-relMaxOff) <= v(j)`.
      if (rj.exactParam !== null && ri.relReg === rj.exactParam && ri.relMaxOff !== null && ri.relMaxOff <= 0) {
        bestOffset = -ri.relMaxOff;
      }
      // Proven polynomial inequality via `symMax`/`symExact` and `st.ineqs`.
      const pI = ri.symMax ?? ri.symExact;
      const pJ = rj.symExact;
      if (pI !== null && pJ !== null) {
        const pIPlus1 = polyAddConst(pI, 1);
        if (pIPlus1 !== null && polyProvesLeq(pIPlus1, pJ, varMins, st.ineqs)) {
          if (bestOffset === null || 1 > bestOffset) bestOffset = 1;
        } else if (polyProvesLeq(pI, pJ, varMins, st.ineqs)) {
          if (bestOffset === null || 0 > bestOffset) bestOffset = 0;
        }
      }
      if (bestOffset !== null) {
        regLeq.push({ lo: i, hi: j, offset: bestOffset });
      }
    }
  }
  const liveStack = st.pushed.length * arch.slotBytes + st.frameBytes;
  const frame = emptyFrame(st.entryStackResidue);
  frame.rspOffset = liveStack;
  frame.frameAlloc = liveStack;
  return {
    regs,
    lenLo: 0,
    lenHi: MAX_TRACKED,
    lengthRegion: "buf",
    regions: [],
    frame,
    flags: null,
    written: noWritten(arch.gprCount),
    ...(regLeq.length > 0 ? { regLeq } : {}),
  };
}

function isCatProvablyNonStackDisjointWrite(insn: DecodedInsn, state: CatState, arch: ArchDescriptor): boolean {
  let hasNonStackWrite = false;
  for (let mi = 0; mi < insn.memAccess.length; mi++) {
    const access = insn.memAccess[mi]!;
    if (access.kind === "read") continue;
    if (access.ripRelative || access.base === null) return false;
    if (archNormalizeReg(arch, access.base) === arch.stackReg) continue;
    hasNonStackWrite = true;
    const baseIdx = gprIdx(arch, access.base);
    if (baseIdx < 0) return false;
    const bv = state.regs[baseIdx] as CatRegVal;
    if (bv.tag !== "ptr" || bv.nullable) return false;
    if (bv.access === "read") return false;
    if (bv.regions.length === 0 || bv.regions.indexOf("stack") >= 0) return false;
  }
  return hasNonStackWrite;
}

/**
 * Verifies the bytes of one routine against a contract, with no bundle around them.
 *
 * `dirPath` names the bundle the routine and contract came from when there is one. A
 * contract and a hex string supplied on the command line have none, so their public cases
 * are not run.
 */
function contractHasNoCaptureParam(contract: RoutineContract): boolean {
  for (let i = 0; i < contract.abi.params.length; i++) {
    const p = contract.abi.params[i]!;
    if ((p.kind === "ptr" || p.kind === "struct_ptr") && p.no_capture === true) {
      return true;
    }
  }
  return false;
}

export function verifyContractBytes(
  contract: RoutineContract,
  bytes: readonly number[],
  dirPath: string | null = null,
  sealedFiles: ReadonlySet<string> | null = null,
  rootReal: string | null = null,
  rodataBytes: readonly number[] | null = null,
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
  let rodataCtx: CatalogRodataCtx | null = null;
  let jumpTableCtx: JumpTableContext | null = null;
  if (contract.rodata !== null && contract.rodata.pc_rel_offset !== undefined) {
    if (rodataBytes === null) {
      return fail(
        "catalog-digest-mismatch",
        "contract declares rodata.pc_rel_offset, but sealed rodata bytes were not supplied",
        contract.id,
        contract.version,
      );
    }
    if (rodataBytes.length !== contract.rodata.bytes) {
      return fail(
        "catalog-digest-mismatch",
        `rodata is ${String(rodataBytes.length)} bytes, contract declares ${String(contract.rodata.bytes)}`,
        contract.id,
        contract.version,
      );
    }
    const roBuf = Buffer.alloc(rodataBytes.length);
    for (let i = 0; i < rodataBytes.length; i++) {
      roBuf[i] = rodataBytes[i] as number;
    }
    const actualRoSha = sha256Buffer(roBuf);
    if (actualRoSha !== contract.rodata.sha256) {
      return fail(
        "catalog-digest-mismatch",
        `rodata digest (${actualRoSha}) disagrees with contract.rodata.sha256 (${contract.rodata.sha256})`,
        contract.id,
        contract.version,
      );
    }
    rodataCtx = {
      codeVa: CATALOG_PC_REL_CODE_VA,
      rodataVa: CATALOG_PC_REL_CODE_VA + contract.rodata.pc_rel_offset,
      rodataBase: contract.rodata.pc_rel_offset,
      bytes: contract.rodata.bytes,
      align: contract.rodata.align,
    };
    jumpTableCtx = {
      codeVa: CATALOG_PC_REL_CODE_VA,
      roRegions: [
        {
          va: rodataCtx.rodataVa,
          bytes: rodataBytes,
          align: contract.rodata.align,
        },
      ],
      isPie: true,
      isPageFixedVa: false,
    };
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
  const allInsns = decoded.insns;

  // Profile verdict and no-external-call / no-uncertified-indirect-jump enforcement
  let syscallCount = 0;
  for (const insn of allInsns) {
    if (insn.opClass === "call") {
      if (
        contract.verification_mode === "audited_syscall_primitive" ||
        insn.branchTarget === null ||
        insn.branchTarget < 0 ||
        insn.branchTarget >= bytes.length
      ) {
        return fail("external-call-not-allowed", "catalog bundles must not contain external call instructions", contract.id, contract.version, insn);
      }
    }
    if (insn.opClass === "jmp_indirect") {
      const canDeferJumpTable =
        contract.verification_mode === "self_verified" &&
        jumpTableCtx !== null &&
        (arch.id !== "linux-aarch64" || (insn.opName === "br" && insn.srcReg !== "x18"));
      if (!canDeferJumpTable) {
        return fail(
          "opcode-not-allowed",
          "catalog bundles must not contain uncertified indirect jump instructions",
          contract.id,
          contract.version,
          insn,
        );
      }
      continue;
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
      const deferArm64RoAdr =
        contract.verification_mode === "self_verified" &&
        arch.id === "linux-aarch64" &&
        jumpTableCtx !== null &&
        insn.opClass === "adr" &&
        (insn.opName === "adr" || insn.opName === "adrp") &&
        insn.dstReg !== "x18";
      if (deferArm64RoAdr) {
        continue;
      }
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

  const cross = crossCheckForArch(arch, bytes, allInsns);
  if (cross.ok === false) {
    return fail(cross.code, cross.message, contract.id, contract.version);
  }

  const fullIndexOf = new Map<number, number>();
  for (let i = 0; i < allInsns.length; i++) {
    fullIndexOf.set((allInsns[i] as DecodedInsn).offset, i);
  }

  if (!Array.isArray(contract.allowed_entry_offsets) || !contract.allowed_entry_offsets.includes(0)) {
    return fail(
      "contract-violation",
      "allowed_entry_offsets must include offset 0",
      contract.id,
      contract.version,
    );
  }
  for (const entryOff of contract.allowed_entry_offsets) {
    if (!fullIndexOf.has(entryOff)) {
      return fail(
        "entry-into-interior",
        `allowed_entry_offsets contains offset ${String(entryOff)}, which is not a decoded instruction boundary`,
        contract.id,
        contract.version,
      );
    }
  }

  if (contract.verification_mode === "audited_syscall_primitive") {
    if (contractHasNoCaptureParam(contract)) {
      return fail(
        "contract-violation",
        'no_capture parameter requires verification_mode "self_verified"',
        contract.id,
        contract.version,
      );
    }
    for (const insn of allInsns) {
      for (const mem of insn.memAccess) {
        if (mem.ripRelative) {
          if (rodataCtx === null || mem.kind !== "read" || insn.opClass === "lea") {
            return fail("illegal-memory-access", "RIP-relative or absolute addressing is not allowed", contract.id, contract.version, insn);
          }
          const targetRel = insn.opClass === "ldr_lit" ? mem.disp : insn.offset + insn.length + mem.disp;
          if (targetRel < rodataCtx.rodataBase || targetRel + mem.width > rodataCtx.rodataBase + rodataCtx.bytes) {
            return fail("illegal-memory-access", "RIP-relative read leaves sealed rodata bounds", contract.id, contract.version, insn);
          }
          const req = mem.requiredAlign ?? 1;
          if (req > 1 && gcdAlign(clampAlign(rodataCtx.align), targetRel - rodataCtx.rodataBase) < req) {
            return fail("unaligned-memory-access", "RIP-relative read violates rodata alignment", contract.id, contract.version, insn);
          }
          continue;
        }
        if (mem.base === null) {
          return fail("illegal-memory-access", "RIP-relative or absolute addressing is not allowed", contract.id, contract.version, insn);
        }
      }
    }
    const cases = publicCases(dirPath, contract, bytes, sealedFiles, rootReal, rodataBytes);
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
      code: "audited-syscall-verified",
      message: "audited syscall primitive verified",
      id: contract.id,
      version: contract.version,
      offset: null,
      bytesHex: null,
      facts: {
        bytes: bytes.length,
        instructions: allInsns.length,
        loops: 0,
        stackBytes: contract.abi.stack_bytes,
        isaProfile: contract.isa_profile,
        verificationMode: contract.verification_mode,
        oracleName: cross.oracle,
      },
      cases,
    };
  }

  const partRes = partitionIntraBundleCalls(allInsns, fullIndexOf, bytes.length, contract, arch);
  if (partRes.ok === false) {
    return fail(partRes.code, partRes.message, contract.id, contract.version, partRes.insn);
  }
  const part = partRes.partition;
  const insns = part.main.insns;
  const indexOf = part.main.indexOf;

  const helperCfgs = new Map<number, Cfg>();
  for (let hi = 0; hi < part.helperOffsets.length; hi++) {
    const hOff = part.helperOffsets[hi]!;
    const hSub = part.helpers.get(hOff)!;
    const hCfgRes = buildCfg(hSub.insns, hSub.indexOf, bytes.length);
    if (hCfgRes.ok === false) {
      return {
        ok: false,
        code: hCfgRes.violation.code,
        message: hCfgRes.violation.message,
        id: contract.id,
        version: contract.version,
        offset: hCfgRes.violation.offset,
        bytesHex: hCfgRes.violation.bytesHex,
        facts: null,
      };
    }
    helperCfgs.set(hOff, hCfgRes.cfg);
  }

  const discoveredJt = discoverJumpTables(insns, indexOf, bytes.length, jumpTableCtx, arch);
  if (discoveredJt.ok === false) {
    return {
      ok: false,
      code: discoveredJt.violation.code,
      message: discoveredJt.violation.message,
      id: contract.id,
      version: contract.version,
      offset: discoveredJt.violation.offset,
      bytesHex: discoveredJt.violation.bytesHex,
      facts: null,
    };
  }
  const jtMap = discoveredJt.targetsByJmpIndex.size > 0 ? discoveredJt.targetsByJmpIndex : null;
  const jumpTableLeaOffsets = new Set<number>();
  const codeBaseLeaOffsets = new Set<number>();
  for (let t = 0; t < discoveredJt.tables.length; t++) {
    const tbl = discoveredJt.tables[t] as CertifiedJumpTable;
    jumpTableLeaOffsets.add((insns[tbl.leaIndex] as DecodedInsn).offset);
    if (tbl.baseLeaIndex !== null) {
      codeBaseLeaOffsets.add((insns[tbl.baseLeaIndex] as DecodedInsn).offset);
    }
  }

  const cfgRes = buildCfg(insns, indexOf, bytes.length, null, jtMap);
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

  const extraEntryIndicesList: number[] = [];
  const extraEntryIndicesSet = new Set<number>();
  for (const entryOff of contract.allowed_entry_offsets) {
    if (entryOff > 0) {
      const eIdx = indexOf.get(entryOff);
      if (eIdx !== undefined) {
        extraEntryIndicesList.push(eIdx);
        extraEntryIndicesSet.add(eIdx);
      }
    }
  }

  const roDataDefs = new Map<number, CatalogRoDataDef>();
  if (arch.id === "linux-aarch64") {
    const spanCtx =
      rodataCtx !== null
        ? { codeVa: rodataCtx.codeVa, roSpans: [{ va: rodataCtx.rodataVa, byteLength: rodataCtx.bytes }] }
        : null;
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i] as DecodedInsn;
      if (insn.opClass !== "adr" || codeBaseLeaOffsets.has(insn.offset)) continue;
      const roTarget = findArm64RoDataTargetForSpans(
        insns,
        cfg,
        i,
        spanCtx,
        arch,
        extraEntryIndicesSet.size > 0 ? extraEntryIndicesSet : null,
      );
      if (roTarget.ok === false) {
        const errCode = jumpTableLeaOffsets.has(insn.offset)
          ? "unproven-indirect-jump"
          : roTarget.reason === "mid-pair-branch"
            ? "illegal-memory-access"
            : "opcode-not-allowed";
        return fail(errCode, roTarget.message, contract.id, contract.version, insn);
      }
      const baseAlign = rodataCtx !== null ? clampAlign(rodataCtx.align) : 1;
      roDataDefs.set(roTarget.defOffset, {
        offset: roTarget.offset,
        align: gcdAlign(baseAlign, roTarget.offset),
      });
    }
  } else if (arch.id === "linux-x86_64" && rodataCtx !== null) {
    const baseAlign = clampAlign(rodataCtx.align);
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i] as DecodedInsn;
      if (insn.opName !== "lea" || insn.opWidth !== 64 || insn.dstReg === null || insn.memAccess.length !== 1) continue;
      const access = insn.memAccess[0]!;
      if (!access.ripRelative || access.index !== null || access.base !== null) continue;
      const targetRel = insn.offset + insn.length + access.disp;
      if (targetRel >= rodataCtx.rodataBase && targetRel <= rodataCtx.rodataBase + rodataCtx.bytes) {
        const off = targetRel - rodataCtx.rodataBase;
        roDataDefs.set(insn.offset, {
          offset: off,
          align: gcdAlign(baseAlign, off),
        });
      }
    }
  }

  const isBackEdge = (from: number, to: number): boolean => {
    for (const loop of cfg.loops) {
      if (loop.back === from && loop.header === to) return true;
    }
    return false;
  };

  const profile = profileForContract(contract);
  if (contractHasNoCaptureParam(contract)) {
    if (contract.allowed_entry_offsets.length !== 1 || contract.allowed_entry_offsets[0] !== 0) {
      return fail(
        "contract-violation",
        "no_capture requires allowed_entry_offsets to be [0] (interior entry points are not supported)",
        contract.id,
        contract.version,
      );
    }
    if (part.helperOffsets.length > 0) {
      return fail(
        "contract-violation",
        "no_capture catalog verification does not support internal helper sub-calls",
        contract.id,
        contract.version,
      );
    }
    const noCaptureProfile: LeafProfile = {
      ...profile,
      maxStackBytes: Math.min(profile.maxStackBytes, MAX_CATALOG_STACK_BYTES),
    };
    const selfCallCtx: CallContext | null = part.hasSelfRecursion
      ? {
          callerRangeId: contract.id,
          callerVa: 0,
          targets: [
            {
              rangeId: contract.id,
              entryVa: 0,
              allowedOffsets: contract.allowed_entry_offsets,
              contract,
              callees: [contract.id],
            },
          ],
        }
      : null;
    const ncRes = verifyStructure(
      insns,
      bytes.length,
      noCaptureProfile,
      selfCallCtx,
      contract,
      null,
      null,
      jumpTableCtx,
    );
    if (ncRes.ok === false) {
      let badInsn: DecodedInsn | null = null;
      if (ncRes.offset !== null) {
        const idx = indexOf.get(ncRes.offset);
        if (idx !== undefined) badInsn = insns[idx] as DecodedInsn;
      }
      return fail(ncRes.code, ncRes.message, contract.id, contract.version, badInsn);
    }
  }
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

  // Collect finite widening thresholds from small immediate comparisons so constant-bounded
  // counters (e.g. `cmp r9d, 0x3e; ja` + two `inc`s -> 64) reach exact fixed points before WIDEN_CAP.
  const thresholdSet = new Set<number>();
  for (const insn of insns) {
    if (insn.opName === "cmp" && insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= WIDEN_CAP) {
      for (let d = -1; d <= 2; d++) {
        const v = insn.immediate + d;
        if (v >= 0 && v <= WIDEN_CAP) thresholdSet.add(v);
      }
    }
  }
  const contractParamMin: number[] = [];
  for (let i = 0; i < 16; i++) contractParamMin.push(0);
  for (const param of contract.abi.params) {
    if (param.kind === "int" && param.min >= 0) {
      const pIdx = gprIdx(arch, param.reg);
      if (pIdx >= 0) contractParamMin[pIdx] = param.min;
      if (!isWideU64Param(param.width, param.max)) {
        const lim = limitValue(param.max, profile);
        if (lim >= 0 && lim <= 67108864) {
          if (lim > 0) thresholdSet.add(lim - 1);
          thresholdSet.add(lim);
          thresholdSet.add(lim + 1);
          if (lim * 2 <= 67108864) thresholdSet.add(lim * 2);
        }
      }
    }
  }
  thresholdSet.add(WIDEN_CAP);
  thresholdSet.add(0x7fffffff);
  const thresholds = Array.from(thresholdSet).sort((a, b) => a - b);
  const intraCtx: CatIntraCallCtx | null = part.hasCalls
    ? {
        partition: part,
        profile,
        byteLength: bytes.length,
        helperCfgs,
        helperCache: new Map<number, HelperEvalCacheEntry[]>(),
        helperMaxStack: new Map<number, number>(),
        helperMaxLoops: new Map<number, number>(),
        helperVerifiedChecked: new Set<number>(),
        evalCount: 0,
        peakStack: 0,
        isHelper: false,
        callerSavedRegs: null,
      }
    : null;
  const aux: VerifyAux = {
    thresholds,
    rodataCtx,
    roDataDefs,
    codeBaseLeaOffsets,
    intra: intraCtx,
  };

  // Detect any 2D nested loop `(outerReg, innerReg)` guarded by `cmp innerReg, boundReg; jae`
  // so 2D linear pointer walks `off == (outer * W + inner) * stride` can be seeded and verified.
  const innerHeaderGuard = new Map<number, { innerReg: string; boundReg: string }>();
  for (const loop of cfg.loops) {
    const h = insns[loop.header] as DecodedInsn;
    const h1 = insns[loop.header + 1];
    if (
      h.opName === "cmp" &&
      h.dstReg !== null &&
      h.srcReg !== null &&
      h.memAccess.length === 0 &&
      h1 !== undefined &&
      h1.opClass === "jcc" &&
      (h1.condition === "ae" || h1.condition === "ge")
    ) {
      innerHeaderGuard.set(loop.header, {
        innerReg: archNormalizeReg(arch, h.dstReg),
        boundReg: archNormalizeReg(arch, h.srcReg),
      });
    }
  }

  const entryIndices: number[] = [];
  for (const entryOff of contract.allowed_entry_offsets) {
    const idx = indexOf.get(entryOff) as number;
    entryIndices.push(idx);
    states[idx] = normalizeCatState(arch, entryStateFor(contract, arch), lengthParamIndices, paramMax);
    pushWork(idx);
  }

  /**
   * Synthesizes candidate symbolic pointer walks (`SymPtrWalk` and `SymPtrWalk2D`) on the
   * first back-edge arrival when `prev` had `counter == 0` and `incoming` has `counter == 1`.
   * Soundness is enforced automatically by `commonSymWalks` / `commonSymWalks2D` on subsequent
   * iterations: any walk that is not truly preserved on every back-edge path is dropped!
   */
  const synthesizeSymWalksOnBackEdge = (succ: number, prev: CatState, incoming: CatState): void => {
    for (let i = 0; i < 16; i++) {
      const pa = prev.regs[i] as CatRegVal;
      const pb = incoming.regs[i] as CatRegVal;
      if (pa.tag !== "ptr" || pb.tag !== "ptr" || pa.paramReg !== pb.paramReg) continue;
      if (pa.offPoly === null || pb.offPoly === null) continue;
      const stride = polySub(pb.offPoly, pa.offPoly);
      if (stride === null || stride.length === 0) continue;
      if (!polyGuaranteedNonNeg(stride, new Map<string, number>())) continue;
      const strideConst = polyConstValue(stride);

      // Countdown fixed-span walk: counter stepped K -> K-1 while pointer stepped init -> init + strideConst
      // (`off + stride * counter == fixedSpan + (init + K * stride - fixedSpan)`).
      if (pa.fixedSpan !== null && strideConst !== null && strideConst > 0 && pa.offLo !== null && pa.offHi !== null && pa.offLo === pa.offHi) {
        const initOff = pa.offLo;
        for (let c = 0; c < 16; c++) {
          const ca = prev.regs[c] as CatRegVal;
          const cb = incoming.regs[c] as CatRegVal;
          if (ca.tag === "int" && cb.tag === "int" && ca.lo === ca.hi && cb.lo === cb.hi && ca.lo === cb.lo + 1 && ca.lo >= 1) {
            const cReg = arch.gpr64[c] as string;
            const sum = initOff + ca.lo * strideConst - pa.fixedSpan;
            if (sum >= -4096 && sum <= 4096) {
              const cw: CatWalk = { reg: cReg, scale: strideConst, sum };
              let dup = false;
              for (const ex of pa.walks) {
                if (ex.reg === cw.reg && ex.scale === cw.scale && ex.sum === cw.sum) {
                  dup = true;
                  break;
                }
              }
              if (!dup) {
                pa.walks.push(cw);
                pb.walks.push(cw);
              }
            }
          }
        }
      }

      // 1D symbolic walk: counter stepped 0 -> 1 with exact stridePoly.
      for (let c = 0; c < 16; c++) {
        const ca = prev.regs[c] as CatRegVal;
        const cb = incoming.regs[c] as CatRegVal;
        if (ca.tag === "int" && cb.tag === "int" && ca.lo === 0 && ca.hi === 0 && cb.lo === 1 && cb.hi === 1) {
          const cReg = arch.gpr64[c] as string;
          const sw: SymPtrWalk = { counterReg: cReg, initPoly: pa.offPoly, stridePoly: stride };
          let dup = false;
          for (const ex of pa.symWalks) {
            if (ex.counterReg === sw.counterReg && polyEqual(ex.initPoly, sw.initPoly) && polyEqual(ex.stridePoly, sw.stridePoly)) {
              dup = true;
              break;
            }
          }
          if (!dup && pa.symWalks.length < 4) {
            pa.symWalks.push(sw);
            // Adjust pb's initPoly to match after counter=1: `off_b - 1 * stride == pa.offPoly`.
            pb.symWalks.push({ counterReg: cReg, initPoly: pa.offPoly, stridePoly: stride });
          }
        }
      }

      // 2D symbolic walk: inner counter stepped 0 -> 1 with constant `strideConst > 0`
      // and an outer counter is currently 0 while inner header compares `innerReg` against `boundReg`!
      const guard = innerHeaderGuard.get(succ);
      if (guard !== undefined && strideConst !== null && strideConst > 0) {
        const iIdx = gprIdx(arch, guard.innerReg);
        const bIdx = gprIdx(arch, guard.boundReg);
        const ia = iIdx >= 0 ? (prev.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        const ib = iIdx >= 0 ? (incoming.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        const bv = bIdx >= 0 ? (prev.regs[bIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
        const paConst = polyConstValue(pa.offPoly);
        if (
          paConst !== null &&
          ia.tag === "int" && ia.lo === 0 && ia.hi === 0 &&
          ib.tag === "int" && ib.lo === 1 && ib.hi === 1 &&
          bv.tag === "int" && bv.symExact !== null
        ) {
          for (let o = 0; o < 16; o++) {
            const oReg = arch.gpr64[o] as string;
            if (oReg === guard.innerReg || oReg === guard.boundReg) continue;
            const oa = prev.regs[o] as CatRegVal;
            const ob = incoming.regs[o] as CatRegVal;
            if (oa.tag === "int" && oa.lo === 0 && oa.hi === 0 && ob.tag === "int" && ob.lo === 0 && ob.hi === 0) {
              const sw2: SymPtrWalk2D = {
                outerReg: oReg,
                innerReg: guard.innerReg,
                outerStridePoly: bv.symExact,
                innerStride: strideConst,
                initConst: paConst,
                awaitingInnerReset: false,
              };
              let dup = false;
              for (const ex of pa.symWalks2D) {
                if (ex.outerReg === sw2.outerReg && ex.innerReg === sw2.innerReg && polyEqual(ex.outerStridePoly, sw2.outerStridePoly) && ex.innerStride === sw2.innerStride && ex.initConst === sw2.initConst) {
                  dup = true;
                  break;
                }
              }
              if (!dup && pa.symWalks2D.length < 4) {
                pa.symWalks2D.push(sw2);
                pb.symWalks2D.push(sw2);
              }
            }
          }
        }
      }
    }
  };

  const deliver = (from: number, succ: number, incomingRaw: CatState): CatalogVerifyReport | null => {
    const incoming = normalizeCatState(arch, incomingRaw, lengthParamIndices, paramMax);
    const prev = states[succ];
    if (prev === null || prev === undefined) {
      states[succ] = incoming;
      pushWork(succ);
      return null;
    }
    const back = isBackEdge(from, succ);
    if (back) {
      synthesizeSymWalksOnBackEdge(succ, prev, incoming);
    }
    const joined = joinStates(arch, prev, incoming, back, aux.thresholds, contractParamMin);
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
  const maxSteps = insns.length * 128 + 512;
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
    const stepped = stepCatalogInsn(state, insn, contract, MAX_CATALOG_STACK_BYTES, arch, aux, idx, false);
    if (stepped.ok === false) {
      return fail(stepped.code, stepped.message, contract.id, contract.version, insn);
    }
    // Bind `READY4` geometric-series ratio when `mov ecx, 4` runs right before the shift loop.
    if (
      insn.opName === "mov" &&
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === "rcx" &&
      insn.immediate === 4
    ) {
      for (let ri = 0; ri < 16; ri++) {
        const rv = stepped.state.regs[ri] as CatRegVal;
        if (rv.tag === "int" && rv.geomShiftReg === "READY4") {
          rv.geomShiftReg = "rcx";
        }
      }
    }
    const usedStack = stepped.state.pushed.length * arch.slotBytes + stepped.state.frameBytes;
    if (usedStack > peakStack) peakStack = usedStack;

    if (insn.opClass === "jcc" && insn.condition !== null) {
      const fallIdx = !insn.terminates && idx + 1 < insns.length ? idx + 1 : -1;
      const targetIdx = insn.branchTarget !== null ? (indexOf.get(insn.branchTarget) ?? -1) : -1;
      if (fallIdx >= 0 && fallIdx === targetIdx) {
        // Zero-displacement conditional branch: both taken and fallthrough reach `fallIdx`,
        // so never prune the fallthrough edge regardless of branch-condition feasibility.
        const problem = deliver(idx, fallIdx, stepped.state);
        if (problem !== null) return problem;
      } else {
        const taken = refineCatalogInsnBranch(arch, stepped.state, insn, true, aux, idx);
        const fall = refineCatalogInsnBranch(arch, stepped.state, insn, false, aux, idx);
        if (targetIdx >= 0 && taken !== null) {
          const problem = deliver(idx, targetIdx, taken);
          if (problem !== null) return problem;
        }
        if (fallIdx >= 0 && fall !== null) {
          const problem = deliver(idx, fallIdx, fall);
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

  // Sound RPO descending narrowing: propagating narrowed states in RPO order ensures straight-line
  // chains of arbitrary length converge in a single pass while preserving every loop post-fixpoint
  // (`F(S_k) <= S_k`).
  const maxNarrowPasses = 8;
  for (let pass = 0; pass < maxNarrowPasses; pass++) {
    const narrowed: (CatState | null)[] = [];
    for (let i = 0; i < insns.length; i++) narrowed.push(null);
    for (const idx of entryIndices) {
      narrowed[idx] = normalizeCatState(arch, entryStateFor(contract, arch), lengthParamIndices, paramMax);
    }
    const pushNarrow = (from: number, succ: number, incomingRaw: CatState): void => {
      const incoming = normalizeCatState(arch, incomingRaw, lengthParamIndices, paramMax);
      const prev = narrowed[succ];
      if (prev === null || prev === undefined) {
        narrowed[succ] = incoming;
        return;
      }
      const prevCopy = copyState(prev);
      const incCopy = copyState(incoming);
      for (let ri = 0; ri < 16; ri++) {
        const pa = prevCopy.regs[ri] as CatRegVal;
        const pb = incCopy.regs[ri] as CatRegVal;
        if (pa.tag !== "ptr" || pb.tag !== "ptr" || pa.paramReg !== pb.paramReg) continue;
        if (pa.offPoly !== null && pb.symWalks.length > 0) {
          for (const sw of pb.symWalks) {
            const cIdx = gprIdx(arch, sw.counterReg);
            const cv = cIdx >= 0 ? (prevCopy.regs[cIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (cv.tag === "int" && cv.lo === 0 && cv.hi === 0 && polyEqual(pa.offPoly, sw.initPoly)) {
              let dup = false;
              for (const ex of pa.symWalks) {
                if (ex.counterReg === sw.counterReg && polyEqual(ex.initPoly, sw.initPoly) && polyEqual(ex.stridePoly, sw.stridePoly)) { dup = true; break; }
              }
              if (!dup) pa.symWalks.push(sw);
            }
          }
        }
        if (pb.offPoly !== null && pa.symWalks.length > 0) {
          for (const sw of pa.symWalks) {
            const cIdx = gprIdx(arch, sw.counterReg);
            const cv = cIdx >= 0 ? (incCopy.regs[cIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (cv.tag === "int" && cv.lo === 0 && cv.hi === 0 && polyEqual(pb.offPoly, sw.initPoly)) {
              let dup = false;
              for (const ex of pb.symWalks) {
                if (ex.counterReg === sw.counterReg && polyEqual(ex.initPoly, sw.initPoly) && polyEqual(ex.stridePoly, sw.stridePoly)) { dup = true; break; }
              }
              if (!dup) pb.symWalks.push(sw);
            }
          }
        }
        if (pa.offPoly !== null && pb.symWalks2D.length > 0) {
          for (const sw2 of pb.symWalks2D) {
            if (sw2.awaitingInnerReset) continue;
            const oIdx = gprIdx(arch, sw2.outerReg);
            const iIdx = gprIdx(arch, sw2.innerReg);
            const ov = oIdx >= 0 ? (prevCopy.regs[oIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            const iv = iIdx >= 0 ? (prevCopy.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (ov.tag === "int" && ov.lo === 0 && ov.hi === 0 && iv.tag === "int" && iv.lo === 0 && iv.hi === 0 && polyConstValue(pa.offPoly) === sw2.initConst) {
              let dup = false;
              for (const ex of pa.symWalks2D) {
                if (ex.outerReg === sw2.outerReg && ex.innerReg === sw2.innerReg && polyEqual(ex.outerStridePoly, sw2.outerStridePoly) && ex.innerStride === sw2.innerStride && ex.initConst === sw2.initConst && ex.awaitingInnerReset === sw2.awaitingInnerReset) { dup = true; break; }
              }
              if (!dup) pa.symWalks2D.push(sw2);
            }
          }
        }
        if (pb.offPoly !== null && pa.symWalks2D.length > 0) {
          for (const sw2 of pa.symWalks2D) {
            if (sw2.awaitingInnerReset) continue;
            const oIdx = gprIdx(arch, sw2.outerReg);
            const iIdx = gprIdx(arch, sw2.innerReg);
            const ov = oIdx >= 0 ? (incCopy.regs[oIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            const iv = iIdx >= 0 ? (incCopy.regs[iIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (ov.tag === "int" && ov.lo === 0 && ov.hi === 0 && iv.tag === "int" && iv.lo === 0 && iv.hi === 0 && polyConstValue(pb.offPoly) === sw2.initConst) {
              let dup = false;
              for (const ex of pb.symWalks2D) {
                if (ex.outerReg === sw2.outerReg && ex.innerReg === sw2.innerReg && polyEqual(ex.outerStridePoly, sw2.outerStridePoly) && ex.innerStride === sw2.innerStride && ex.initConst === sw2.initConst && ex.awaitingInnerReset === sw2.awaitingInnerReset) { dup = true; break; }
              }
              if (!dup) pb.symWalks2D.push(sw2);
            }
          }
        }
      }
      if (isBackEdge(from, succ)) {
        synthesizeSymWalksOnBackEdge(succ, prevCopy, incCopy);
      }
      for (let ri = 0; ri < 16; ri++) {
        const pa = prevCopy.regs[ri] as CatRegVal;
        const pb = incCopy.regs[ri] as CatRegVal;
        if (pa.tag !== "ptr" || pb.tag !== "ptr" || pa.paramReg !== pb.paramReg || pa.fixedSpan === null || pa.fixedSpan !== pb.fixedSpan) continue;
        if (pa.offLo !== null && pa.offLo === pa.offHi && pb.walks.length > 0) {
          for (const w of pb.walks) {
            const cIdx = gprIdx(arch, w.reg);
            const cv = cIdx >= 0 ? (prevCopy.regs[cIdx] as CatRegVal) : ({ tag: "other" } as CatRegVal);
            if (cv.tag === "int" && cv.lo === cv.hi && pa.offLo + cv.lo * w.scale === pa.fixedSpan + w.sum) {
              let dup = false;
              for (const ex of pa.walks) {
                if (ex.reg === w.reg && ex.scale === w.scale && ex.sum === w.sum) { dup = true; break; }
              }
              if (!dup) pa.walks.push(w);
            }
          }
        }
      }
      const joined = joinStates(arch, prevCopy, incCopy, false, aux.thresholds, contractParamMin);
      if (joined.ok) {
        const norm = normalizeCatState(arch, joined.state, lengthParamIndices, paramMax);
        narrowed[succ] = norm;
      }
    };
    // Seed loop headers with their previous post-fixpoint state before sweeping in RPO order,
    // so back-edge predecessors remain soundly covered while straight-line chains narrow in 1 pass!
    const loopHeaderSet = new Set<number>();
    for (const loop of cfg.loops) loopHeaderSet.add(loop.header);
    for (let k = 0; k < cfg.rpo.length; k++) {
      const idx = cfg.rpo[k] as number;
      // At a loop header, use `states[idx]` (sound post-fixpoint); at non-header nodes, use
      // `narrowed[idx]` (already computed from all dominating RPO predecessors) when available!
      const st = loopHeaderSet.has(idx) ? states[idx] : (narrowed[idx] ?? states[idx]);
      if (st === null || st === undefined) continue;
      const insn = insns[idx] as DecodedInsn;
      const stepped = stepCatalogInsn(st, insn, contract, MAX_CATALOG_STACK_BYTES, arch, aux, idx, false);
      if (stepped.ok === false) continue;
      if (
        insn.opName === "mov" &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === "rcx" &&
        insn.immediate === 4
      ) {
        for (let ri = 0; ri < 16; ri++) {
          const rv = stepped.state.regs[ri] as CatRegVal;
          if (rv.tag === "int" && rv.geomShiftReg === "READY4") {
            rv.geomShiftReg = "rcx";
          }
        }
      }
      if (insn.opClass === "jcc" && insn.condition !== null) {
        const fallIdx = !insn.terminates && idx + 1 < insns.length ? idx + 1 : -1;
        const targetIdx = insn.branchTarget !== null ? (indexOf.get(insn.branchTarget) ?? -1) : -1;
        if (fallIdx >= 0 && fallIdx === targetIdx) {
          pushNarrow(idx, fallIdx, stepped.state);
        } else {
          const taken = refineCatalogInsnBranch(arch, stepped.state, insn, true, aux, idx);
          const fall = refineCatalogInsnBranch(arch, stepped.state, insn, false, aux, idx);
          if (targetIdx >= 0 && taken !== null) pushNarrow(idx, targetIdx, taken);
          if (fallIdx >= 0 && fall !== null) pushNarrow(idx, fallIdx, fall);
        }
      } else {
        for (const succ of cfg.succ[idx] as number[]) {
          pushNarrow(idx, succ, stepped.state);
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
          if (!diff && prevSt.arenaDescWritten !== nextSt.arenaDescWritten) {
            diff = true;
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

  // Sound nested-loop event-counter upper bound: if a register `r` is initialized to 0 before
  // all loops and modified inside loops ONLY by a single `inc r` (with no other writes except
  // callee-saved pop after loop exit), then `r <= product(maxExecs(incIdx) of each enclosing loop)`.
  // For each loop, `backEdgeTrips = maxVal - minVal + 1` bounds how many times the dominating
  // induction step `stepIdx` executes. Any `incIdx` that is dominated by `stepIdx` or cannot
  // reach a loop exit without hitting `stepIdx` executes at most `backEdgeTrips` times; a
  // header-only `incIdx` that can exit before `stepIdx` executes at most `backEdgeTrips + 1` times.
  // Only run dominance-based event-counter bounds when instruction 0 is the sole allowed entry
  // (since `cfg` dominance is rooted at instruction 0; alternate entry offsets can bypass `initZeroIdx`).
  if (!part.hasCalls && cfg.loops.length > 0 && arch.id === "linux-x86_64" && entryIndices.length === 1 && entryIndices[0] === 0) {
    type LoopTripInfo = { backEdgeTrips: number; stepIdx: number; header: number; bodySet: Set<number> };
    const loopsByHeader = new Map<number, Set<number>>();
    const backsByHeader = new Map<number, Set<number>>();
    for (const loop of cfg.loops) {
      let bSet = loopsByHeader.get(loop.header);
      if (bSet === undefined) {
        bSet = new Set<number>();
        loopsByHeader.set(loop.header, bSet);
      }
      for (const bIdx of loop.body) bSet.add(bIdx);
      let bkSet = backsByHeader.get(loop.header);
      if (bkSet === undefined) {
        bkSet = new Set<number>();
        backsByHeader.set(loop.header, bkSet);
      }
      for (const bk of loop.backs) bkSet.add(bk);
    }

    const loopTripInfo = new Map<number, LoopTripInfo>();
    for (const [header, bodySet] of loopsByHeader.entries()) {
      const allBacks = backsByHeader.get(header) as Set<number>;
      let bestInfo: LoopTripInfo | null = null;
      for (const indReg of arch.gpr64) {
        if (indReg === arch.stackReg) continue;
        let writes = 0;
        let writeIdx = -1;
        let sign = 0;
        let ok = true;
        let maxVal = -1;
        let minVal = Number.POSITIVE_INFINITY;
        for (const bIdx of bodySet) {
          const bInsn = insns[bIdx] as DecodedInsn;
          const bSt = states[bIdx];
          if (bSt !== null && bSt !== undefined) {
            const iv = bSt.regs[gprIdx(arch, indReg)] as CatRegVal;
            if (iv.tag === "int" && iv.lo >= 0) {
              if (iv.lo < minVal) minVal = iv.lo;
            } else {
              ok = false;
              break;
            }
          }
          let w = false;
          for (const wr of bInsn.writesRegs) {
            if (archNormalizeReg(arch, wr) === indReg) { w = true; break; }
          }
          if (!w) continue;
          writes += 1;
          writeIdx = bIdx;
          const s = catalogStepSign(arch, bInsn, bSt ?? null, indReg);
          if (s !== 1) { ok = false; break; }
          sign = s;
          if (bSt !== null && bSt !== undefined) {
            const iv = bSt.regs[gprIdx(arch, indReg)] as CatRegVal;
            if (iv.tag === "int" && iv.lo >= 0 && iv.hi <= 1048576) {
              if (iv.hi > maxVal) maxVal = iv.hi;
            } else {
              ok = false;
              break;
            }
          }
        }
        // Structural dominance check: the single step of `indReg` MUST dominate every back-edge
        // of `header` so every back-edge iteration is guaranteed to advance `indReg` by at least +1!
        if (ok && writeIdx >= 0) {
          for (const backIdx of allBacks) {
            if (!dominates(cfg, writeIdx, backIdx)) {
              ok = false;
              break;
            }
          }
        }
        if (ok && sign === 1 && writes === 1 && maxVal >= 0 && minVal <= maxVal) {
          const backEdgeTrips = maxVal - minVal + 1;
          if (bestInfo === null || backEdgeTrips < bestInfo.backEdgeTrips) {
            bestInfo = { backEdgeTrips, stepIdx: writeIdx, header, bodySet };
          }
        }
      }
      if (bestInfo !== null) loopTripInfo.set(header, bestInfo);
    }

    const canExitBeforeStep = (info: LoopTripInfo, startIdx: number): boolean => {
      if (startIdx === info.stepIdx || dominates(cfg, info.stepIdx, startIdx)) return false;
      const seen = new Set<number>([startIdx]);
      const stack: number[] = [startIdx];
      while (stack.length > 0) {
        const u = stack.pop() as number;
        if (u === info.stepIdx) continue;
        for (const v of cfg.succ[u] as number[]) {
          if (!info.bodySet.has(v)) {
            return true;
          }
          if (v === info.header) continue;
          if (!seen.has(v)) {
            seen.add(v);
            stack.push(v);
          }
        }
      }
      return false;
    };

    const allLoopBody = new Set<number>();
    for (const loop of cfg.loops) {
      for (const bIdx of loop.body) allLoopBody.add(bIdx);
    }
    for (const cntReg of arch.gpr64) {
      if (cntReg === arch.stackReg) continue;
      let initZeroIdx = -1;
      let incIdx = -1;
      let valid = true;
      for (let i = 0; i < insns.length; i++) {
        const insn = insns[i] as DecodedInsn;
        if (insn.opClass === "pop") continue;
        let writes = false;
        for (const wr of insn.writesRegs) {
          if (archNormalizeReg(arch, wr) === cntReg) { writes = true; break; }
        }
        if (!writes) continue;
        const fullOrLow32Cnt =
          insn.opWidth >= 32 &&
          (insn.dstSubReg === null || insn.dstSubReg === "full64" || insn.dstSubReg === "low32");
        if (
          fullOrLow32Cnt &&
          insn.opName === "xor" &&
          insn.dstReg !== null &&
          insn.srcReg === insn.dstReg &&
          !allLoopBody.has(i) &&
          initZeroIdx < 0
        ) {
          initZeroIdx = i;
        } else if (fullOrLow32Cnt && insn.opName === "inc" && allLoopBody.has(i) && incIdx < 0) {
          incIdx = i;
        } else {
          valid = false;
          break;
        }
      }
      if (!valid || initZeroIdx < 0 || incIdx < 0) continue;
      // Multiply max trips of all distinct enclosing loop headers containing `incIdx`.
      const enclosingHeaders = new Set<number>();
      for (const loop of cfg.loops) {
        if (loop.body.indexOf(incIdx) >= 0) enclosingHeaders.add(loop.header);
      }
      // Every enclosing loop header MUST be strictly dominated by `initZeroIdx`.
      let dominatesAllHeaders = enclosingHeaders.size > 0;
      for (const h of enclosingHeaders) {
        if (initZeroIdx === h || !dominates(cfg, initZeroIdx, h)) {
          dominatesAllHeaders = false;
          break;
        }
      }
      if (!dominatesAllHeaders) continue;

      // Track instructions reachable after any `pop cntReg` (since `pop` restores an arbitrary
      // saved value and ends the zero-based counter invariant).
      const popCntSet = new Set<number>();
      for (let i = 0; i < insns.length; i++) {
        const insn = insns[i] as DecodedInsn;
        if (insn.opClass !== "pop") continue;
        for (const wr of insn.writesRegs) {
          if (archNormalizeReg(arch, wr) === cntReg) {
            popCntSet.add(i);
            break;
          }
        }
      }
      const reachedAfterPop = new Set<number>();
      if (popCntSet.size > 0) {
        const popQueue: number[] = [];
        for (const pIdx of popCntSet) {
          for (const s of cfg.succ[pIdx] as number[]) {
            if (!reachedAfterPop.has(s)) {
              reachedAfterPop.add(s);
              popQueue.push(s);
            }
          }
        }
        while (popQueue.length > 0) {
          const u = popQueue.pop() as number;
          if (u === initZeroIdx) continue;
          for (const s of cfg.succ[u] as number[]) {
            if (!reachedAfterPop.has(s)) {
              reachedAfterPop.add(s);
              popQueue.push(s);
            }
          }
        }
      }
      if (reachedAfterPop.has(incIdx)) continue;

      let prod = 1;
      let bounded = enclosingHeaders.size > 0;
      for (const h of enclosingHeaders) {
        const info = loopTripInfo.get(h);
        if (info === undefined) {
          bounded = false;
          break;
        }
        const execBound = canExitBeforeStep(info, incIdx) ? info.backEdgeTrips + 1 : info.backEdgeTrips;
        if (prod * execBound > MAX_TRACKED) {
          bounded = false;
          break;
        }
        prod *= execBound;
      }
      if (bounded) {
        const cIdx = gprIdx(arch, cntReg);
        for (let i = 0; i < insns.length; i++) {
          if (i === initZeroIdx || !dominates(cfg, initZeroIdx, i) || reachedAfterPop.has(i)) continue;
          const st = states[i];
          if (st === null || st === undefined) continue;
          const cur = st.regs[cIdx] as CatRegVal;
          if (cur.tag === "int" && cur.lo >= 0 && cur.lo <= prod && cur.hi > prod) {
            const copy = copyRegVal(cur) as IntRegVal;
            copy.hi = prod;
            st.regs[cIdx] = copy;
          }
          // Also propagate to `mov dst, cntReg` right after loops (e.g. `mov eax, r15d` before `ret`)
          // using exact MUST-analysis: narrow `dst` at `j` ONLY when `i` dominates `j` AND NO path
          // from `i` to `j` overwrites `dst` (so CFG joins with an overwriting path are never narrowed).
          const insn = insns[i] as DecodedInsn;
          if (
            insn.opName === "mov" &&
            insn.opWidth >= 32 &&
            (insn.dstSubReg === null || insn.dstSubReg === "full64" || insn.dstSubReg === "low32") &&
            (insn.srcSubReg === null || insn.srcSubReg === "full64" || insn.srcSubReg === "low32") &&
            insn.dstReg !== null &&
            insn.srcReg !== null &&
            insn.memAccess.length === 0 &&
            archNormalizeReg(arch, insn.srcReg) === cntReg &&
            !allLoopBody.has(i)
          ) {
            const dstName = archNormalizeReg(arch, insn.dstReg);
            const dIdx = gprIdx(arch, dstName);
            const killed = new Set<number>();
            const killQ: number[] = [];
            for (let k = 0; k < insns.length; k++) {
              if (k === i) continue;
              const kInsn = insns[k] as DecodedInsn;
              let writesDst = false;
              for (const wr of kInsn.writesRegs) {
                if (archNormalizeReg(arch, wr) === dstName) {
                  writesDst = true;
                  break;
                }
              }
              if (!writesDst) continue;
              for (const s of cfg.succ[k] as number[]) {
                if (s !== i && !killed.has(s)) {
                  killed.add(s);
                  killQ.push(s);
                }
              }
            }
            while (killQ.length > 0) {
              const u = killQ.pop() as number;
              for (const s of cfg.succ[u] as number[]) {
                if (s !== i && !killed.has(s)) {
                  killed.add(s);
                  killQ.push(s);
                }
              }
            }
            for (let j = 0; j < insns.length; j++) {
              if (j === i || !dominates(cfg, i, j) || killed.has(j)) continue;
              const jSt = states[j];
              if (jSt === null || jSt === undefined) continue;
              const jv = jSt.regs[dIdx] as CatRegVal;
              if (jv.tag === "int" && jv.lo >= 0 && jv.lo <= prod && jv.hi > prod) {
                const jCopy = copyRegVal(jv) as IntRegVal;
                jCopy.hi = prod;
                jSt.regs[dIdx] = jCopy;
              }
            }
          }
        }
      }
    }
  }

  // Seed any CFG-reachable block pruned by branch refinement with its CFG predecessor's
  // unrefined pre-branch state so NO CFG-reachable instruction is ever skipped in final checking.
  const prunedStates: (CatState | null)[] = new Array<CatState | null>(insns.length).fill(null);
  const prunedQueue: number[] = [];
  for (let u = 0; u < insns.length; u++) {
    const uSt = states[u];
    if (uSt === null || uSt === undefined) continue;
    const succs = cfg.succ[u] ?? [];
    for (let si = 0; si < succs.length; si++) {
      const v = succs[si]!;
      if (states[v] === null || states[v] === undefined) {
        const seeded = copyState(uSt);
        seeded.flags = null;
        const prevPruned = prunedStates[v] ?? null;
        if (prevPruned === null) {
          prunedStates[v] = seeded;
          prunedQueue.push(v);
        } else {
          const joined = joinStates(arch, prevPruned, seeded, false);
          if (joined.ok === false) {
            return fail("stack-mismatch", joined.message, contract.id, contract.version, insns[v] as DecodedInsn);
          }
          prunedStates[v] = joined.state;
        }
      }
    }
  }
  let prunedSteps = 0;
  const maxPrunedSteps = insns.length * 8 + 64;
  for (let qi = 0; qi < prunedQueue.length && prunedSteps < maxPrunedSteps; qi++) {
    prunedSteps += 1;
    const u = prunedQueue[qi]!;
    const uSt = prunedStates[u] ?? null;
    if (uSt === null) continue;
    const uInsn = insns[u] as DecodedInsn;
    const stepped = stepCatalogInsn(uSt, uInsn, contract, MAX_CATALOG_STACK_BYTES, arch, aux, u, false);
    if (stepped.ok === false) continue;
    const succs = cfg.succ[u] ?? [];
    for (let si = 0; si < succs.length; si++) {
      const v = succs[si]!;
      if (states[v] !== null && states[v] !== undefined) continue;
      const prevPruned = prunedStates[v] ?? null;
      if (prevPruned === null) {
        prunedStates[v] = copyState(stepped.state);
        prunedQueue.push(v);
      } else {
        const joined = joinStates(arch, prevPruned, stepped.state, false);
        if (joined.ok === false) {
          return fail("stack-mismatch", joined.message, contract.id, contract.version, insns[v] as DecodedInsn);
        }
        if (joined.changed) {
          prunedStates[v] = joined.state;
          prunedQueue.push(v);
        }
      }
    }
  }

  // Final fail-closed verification of EVERY non-NOP instruction's memory accesses,
  // stack/clobber invariants, and return postconditions — ZERO instructions are skipped.
  for (let idx = 0; idx < insns.length; idx++) {
    const insn = insns[idx] as DecodedInsn;
    const st = states[idx] ?? prunedStates[idx];
    if (st === null || st === undefined) {
      if (insn.opClass === "nop") continue;
      return fail(
        "unreachable-instruction",
        `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} has no reached dataflow state`,
        contract.id,
        contract.version,
        insn,
      );
    }
    const checked = stepCatalogInsn(st, insn, contract, MAX_CATALOG_STACK_BYTES, arch, aux, idx, true);
    if (checked.ok === false) {
      return fail(checked.code, checked.message, contract.id, contract.version, insn);
    }
  }

  // Post-flow certification of every discovered constant jump table: dominance, single-entry
  // dispatch tail, extra-entry anti-bypass, unclobbered code base, exact `$rodata` base pointer,
  // and proven `0 <= indexReg <= maxIndex` across all converged paths.
  for (let ti = 0; ti < discoveredJt.tables.length; ti++) {
    const t = discoveredJt.tables[ti] as CertifiedJumpTable;
    const loadInsn = insns[t.loadIndex] as DecodedInsn;
    const cfgErr = verifyJumpTableCfgPostFlow(
      t,
      insns,
      cfg,
      arch,
      extraEntryIndicesList.length > 0 ? extraEntryIndicesList : null,
    );
    if (cfgErr !== null) {
      return {
        ok: false,
        code: cfgErr.code,
        message: cfgErr.message,
        id: contract.id,
        version: contract.version,
        offset: cfgErr.offset,
        bytesHex: cfgErr.bytesHex,
        facts: null,
      };
    }
    const loadState = states[t.loadIndex] ?? prunedStates[t.loadIndex];
    if (loadState === null || loadState === undefined) {
      return fail(
        "unproven-indirect-jump",
        "jump table load has no reached dataflow state",
        contract.id,
        contract.version,
        loadInsn,
      );
    }
    const baseRegIdx = gprIdx(arch, t.tableBaseReg);
    const baseVal: CatRegVal = baseRegIdx >= 0 ? (loadState.regs[baseRegIdx] as CatRegVal) : { tag: "other" };
    if (
      baseVal.tag !== "ptr" ||
      baseVal.nullable ||
      baseVal.paramReg !== "$rodata" ||
      baseVal.offLo !== t.tableBaseOffset ||
      baseVal.offHi !== t.tableBaseOffset
    ) {
      return fail(
        "unproven-indirect-jump",
        `jump table base register ${t.tableBaseReg} is not proven to hold the exact sealed rodata table base across all paths`,
        contract.id,
        contract.version,
        loadInsn,
      );
    }
    const rIdx = gprIdx(arch, t.indexReg);
    const idxVal: CatRegVal = rIdx >= 0 ? (loadState.regs[rIdx] as CatRegVal) : { tag: "other" };
    if (idxVal.tag !== "int" || idxVal.lo < 0 || idxVal.hi > t.maxIndex) {
      const detail =
        idxVal.tag === "int"
          ? `proven range [${String(idxVal.lo)}, ${String(idxVal.hi)}]`
          : `unbounded (${idxVal.tag})`;
      return fail(
        "jump-table-unbounded",
        `index register ${t.indexReg} has ${detail} across all paths, exceeding table upper bound ${String(t.maxIndex)}`,
        contract.id,
        contract.version,
        loadInsn,
      );
    }
  }

  const mainCallClobbers = part.hasCalls ? buildCallClobbersMapForSubroutine(arch, part.main, part, contract) : null;
  const loopRes = checkLoops(arch, insns, cfg, states, contract, aux, mainCallClobbers);
  if (loopRes.ok === false) {
    return fail(loopRes.code, loopRes.message, contract.id, contract.version, loopRes.insn);
  }

  let totalLoops = cfg.loops.length;
  let maxRecursionDepth = 0;
  if (intraCtx !== null) {
    if (intraCtx.peakStack > peakStack) peakStack = intraCtx.peakStack;
    for (let hi = 0; hi < part.helperOffsets.length; hi++) {
      const hOff = part.helperOffsets[hi]!;
      if (!intraCtx.helperVerifiedChecked.has(hOff)) {
        const hSub = part.helpers.get(hOff)!;
        return fail(
          "unreachable-instruction",
          `internal helper at 0x${hOff.toString(16)} was never reached by any verified call site`,
          contract.id,
          contract.version,
          hSub.insns[0] ?? null,
        );
      }
      totalLoops += intraCtx.helperMaxLoops.get(hOff) ?? 0;
    }
  }

  if (part.hasSelfRecursion) {
    const flowStates: FlowState[] = new Array<FlowState>(insns.length);
    const provablyDisjointNonStackWrites = new Set<number>();
    for (let idx = 0; idx < insns.length; idx++) {
      const insn = insns[idx] as DecodedInsn;
      const st = states[idx] ?? prunedStates[idx];
      if (st === null || st === undefined) {
        flowStates[idx] = {
          regs: new Array<RegVal>(arch.gprCount).fill(topVal()),
          lenLo: 0,
          lenHi: MAX_TRACKED,
          lengthRegion: "buf",
          regions: [],
          frame: emptyFrame(defaultEntryStackResidue(arch.callReturnPushBytes)),
          flags: null,
          written: noWritten(arch.gprCount),
        };
        continue;
      }
      flowStates[idx] = catStateToRecursionFlowState(st, arch);
      if (insn.memAccess.length > 0 && insn.opName !== "lea" && isCatProvablyNonStackDisjointWrite(insn, st, arch)) {
        provablyDisjointNonStackWrites.add(insn.offset);
      }
    }
    const selfTarget: CallTarget = {
      rangeId: contract.id,
      entryVa: 0,
      allowedOffsets: contract.allowed_entry_offsets,
      contract,
      callees: [contract.id],
    };
    const recCallTargets = new Map<number, CallTarget>();
    for (let idx = 0; idx < insns.length; idx++) {
      const insn = insns[idx] as DecodedInsn;
      if (insn.opClass !== "call" || insn.branchTarget === null) continue;
      if (insn.branchTarget === 0) {
        recCallTargets.set(insn.offset, selfTarget);
      } else {
        const hOff = insn.branchTarget;
        const hStack = intraCtx?.helperMaxStack.get(hOff) ?? 0;
        const hClobbers = part.helperWrittenGprs.get(hOff) ?? [];
        recCallTargets.set(insn.offset, makeSyntheticHelperCallTarget(hOff, contract, hStack, hClobbers));
      }
    }
    const recProfile: LeafProfile = {
      ...profile,
      maxStackBytes: Math.min(profile.maxStackBytes, MAX_CATALOG_STACK_BYTES),
    };
    const recCheck = verifyBoundedRecursion(
      insns,
      cfg,
      flowStates,
      recCallTargets,
      new Map<number, CallTarget>(),
      new Set<string>([contract.id]),
      contract,
      recProfile,
      arch,
      0,
      provablyDisjointNonStackWrites,
      contract.id,
      [selfTarget],
    );
    if (recCheck.ok === false) {
      let recInsn: DecodedInsn | null = null;
      const idxHit = indexOf.get(recCheck.violation.offset);
      if (idxHit !== undefined) recInsn = insns[idxHit] ?? null;
      return fail(recCheck.violation.code, recCheck.violation.message, contract.id, contract.version, recInsn);
    }
    maxRecursionDepth = recCheck.maxDepth;
    if (recCheck.totalStackBytes > peakStack) {
      peakStack = recCheck.totalStackBytes;
    }
  }

  if (peakStack > contract.abi.stack_bytes || peakStack > MAX_CATALOG_STACK_BYTES) {
    return fail(
      "stack-imbalance",
      `worst-case stack usage ${String(peakStack)} B exceeds declared abi.stack_bytes (${String(contract.abi.stack_bytes)} B) or catalog cap (${String(MAX_CATALOG_STACK_BYTES)} B)`,
      contract.id,
      contract.version,
    );
  }

  const cases = publicCases(dirPath, contract, bytes, sealedFiles, rootReal, rodataBytes);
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

  const isVerifyOnly = profileScope(contract.isa_profile) === "verify-only";
  const factsOut: CatalogVerifyFacts = {
    bytes: bytes.length,
    instructions: allInsns.length,
    loops: totalLoops,
    stackBytes: peakStack,
    isaProfile: contract.isa_profile,
    verificationMode: contract.verification_mode,
    oracleName: cross.oracle,
  };
  if (maxRecursionDepth > 0) {
    factsOut.maxRecursionDepth = maxRecursionDepth;
  }
  return {
    ok: true,
    code: "verified",
    message: dirPath === null ? "verified against its contract" : "catalog bundle statically verified against contract",
    id: contract.id,
    version: contract.version,
    offset: null,
    bytesHex: null,
    facts: factsOut,
    cases,
    scope: isVerifyOnly ? "verify-only" : undefined,
    project_and_prove_supported: isVerifyOnly ? false : undefined,
  };
}
