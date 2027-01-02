/**
 * Sound x86-64 symbolic executor and SMT-LIB2 verification-condition emitter over
 * `zerolang`'s `decodeLeaf` IR (`src/verify/decode-x64.ts`).
 *
 * Design invariants:
 * - Zero `BigInt` (uses `U65` hex formatting so Node 24 and `scriptc --strict` agree).
 * - Fail-closed on any unmodeled instruction, `immediate === null`, missing loop
 *   invariant, or missing loop termination ranking measure.
 * - Flat byte-addressed memory `(Array (_ BitVec 64) (_ BitVec 8))` with stack-aware
 *   frame preservation `[rsp0 - stack_bytes - red_zone_bytes, rsp0)`.
 * - Guarded fold axioms (`n < count`, `count < 2^64 - 1`) paired with an automatic
 *   non-vacuity `sat` witness VC.
 */

import { createHash } from "node:crypto";
import { X86_64_ARCH } from "../../arch/descriptor.ts";
import { decodeLeaf, type DecodedInsn } from "../../verify/decode-x64.ts";
import {
  discoverJumpTables,
  type CertifiedJumpTable,
  type JumpTableContext,
} from "../../verify/jump-tables.ts";
import {
  IR_X64_SCHEMA,
  requireTierForConsumer,
  type IrAddr,
  type IrExpr,
  type IrFlagSpec,
  type IrMaskExpr,
  type IrMaskWidth,
  type IrRegPlace,
  type IrStmt,
  type IrVecExpr,
  type IrVecWidth,
  type LiftedInsn,
  type U64Word,
} from "../../verify/ir-x64.ts";
import { liftAndCheckX64 } from "../../verify/lift-x64.ts";
import {
  MAX_ACYCLIC_STEPS,
  MAX_EXEC_TERM_CHARS,
  MAX_JT_ARMS,
  MAX_MERGED_FRONTIER_STATES,
  MAX_PATH_STATES,
  MAX_PREMISE_OBL_WORK_CHARS,
  MAX_PRE_ASSERTS_CHARS,
  MAX_TOTAL_SMT_CHARS,
  MAX_VC_CHARS,
  RO_TABLE_BYTE_PIN_THRESHOLD,
  analyzeAcyclicCfg,
  buildBalancedIteBvTable,
  buildCompactIteFromGuards,
  commonRefPrefixLen,
  commonStringPrefixLen,
  isTrivialTwoWayTautology,
  tryHoistGuardedMemStore,
} from "./cfg-merge.ts";
import {
  DEFAULT_X64_FP_ENV,
  buildFpToBvWitness,
  lowerFpSpecExprToSmt,
  type FpEnvAssumption,
  type FpWitnessBoundVar,
} from "./fp-smt.ts";
import type { FpRoundingMode } from "./fp-ieee.ts";
import { isX64FpMnemonic, stepX64FpInsn } from "./smt-fp-native.ts";
import { buildUnrolledFoldChainParts } from "./unrolled-fold-split.ts";
import {
  MAX_CUTPOINTS,
  canonicalX64RegBase,
  collectFoldsReferencedByPremiseStage,
  collectUsedFoldNames,
  computeFoldEarliestRequiresUse,
  extendedStackLocSort,
  extendedStackLocWidth,
  findDeltaRegCycle,
  findOverlappingStackSpan,
  isStackParamLoc,
  parseExtendedParamLoc,
  subRegForSort,
  validateX64LocForSort,
  type CalleeSummaryHint,
  type ExtendedParamLoc,
  type HintInvariant,
  type ProofHints,
  validateRetExprObservation,
} from "./hints.ts";
import type { ProofPathArm } from "./attestation.ts";
import type { EntryWitnessArmQuery, EntryWitnessPathRecord, EntryWitnessPlan } from "./path-coverage.ts";
import type { RelaxedDivergencePlan } from "./relaxed-divergence.ts";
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

export type SmtVcKind = "non_vacuity" | "proof";

export type SmtVc = {
  name: string;
  kind: SmtVcKind;
  smt2: string;
  /** Optional sound quantifier-free weakening (∀-elimination on fold step axioms); `unsat` here guarantees `smt2` is `unsat`. */
  qfSmt2?: string;
  /** Optional sound quantifier-free weakening split parts (all parts `unsat` guarantees `smt2` is `unsat`). */
  qfParts?: string[];
  /** True only when `qfParts` are emitted as exact-premise goal-conjunct splits (verified by `isExactGoalConjunctSplit`). */
  exactConjunctSplit?: boolean;
  /**
   * Optional sound bounded strengthening (`smt2` plus a small fold-count bound): `sat` here
   * guarantees `smt2` is `sat`. Reported by the emitted `.smt2` set; the solver does not consult
   * it, because a `sat` answer on a weakening falls back to the original query.
   */
  refuteSmt2?: string;
  sha256: string;
};

export type VcEmitResult =
  | {
      ok: true;
      vcs: SmtVc[];
      vcSetSha256: string;
      codeSha256: string;
      insnCount: number;
      lowering?: string;
      irSchema?: string | null;
      wasmFuncIndex?: number;
      atomicsCount?: number;
      sharedMemory?: boolean;
      concurrencyModel?: "single-thread-atomics" | "interference-havoc" | "disjoint-regions" | "rely-guarantee";
      conditionalAssumptions?: readonly string[];
      ownershipPartitionSha256?: string | null;
      relyGuaranteeSha256?: string | null;
      pathCoveragePlan?: EntryWitnessPlan | null;
      relaxedDivergencePlan?: RelaxedDivergencePlan | null;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

const REG64_LIST: readonly string[] = [
  "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];

const ABI_PARAM_REGS: readonly string[] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];

const MAX_TERM_CHARS = 262_144;
const MAX_TERM_CHARS_VEC = 8_388_608;
const MAX_SPLIT_PARTS = 128;
const MAX_SPLIT_TOTAL_LINES = 65_536;
const MAX_SPLIT_TOTAL_CHARS = 16_777_216;

type SubRegInfo = { base: string; part: "full64" | "low32" | "low16" | "low8" | "high8"; width: number };

function lookupSubReg(name: string): SubRegInfo | null {
  if (name === "rax") return { base: "rax", part: "full64", width: 64 };
  if (name === "eax") return { base: "rax", part: "low32", width: 32 };
  if (name === "ax") return { base: "rax", part: "low16", width: 16 };
  if (name === "al") return { base: "rax", part: "low8", width: 8 };
  if (name === "ah") return { base: "rax", part: "high8", width: 8 };
  if (name === "rbx") return { base: "rbx", part: "full64", width: 64 };
  if (name === "ebx") return { base: "rbx", part: "low32", width: 32 };
  if (name === "bx") return { base: "rbx", part: "low16", width: 16 };
  if (name === "bl") return { base: "rbx", part: "low8", width: 8 };
  if (name === "bh") return { base: "rbx", part: "high8", width: 8 };
  if (name === "rcx") return { base: "rcx", part: "full64", width: 64 };
  if (name === "ecx") return { base: "rcx", part: "low32", width: 32 };
  if (name === "cx") return { base: "rcx", part: "low16", width: 16 };
  if (name === "cl") return { base: "rcx", part: "low8", width: 8 };
  if (name === "ch") return { base: "rcx", part: "high8", width: 8 };
  if (name === "rdx") return { base: "rdx", part: "full64", width: 64 };
  if (name === "edx") return { base: "rdx", part: "low32", width: 32 };
  if (name === "dx") return { base: "rdx", part: "low16", width: 16 };
  if (name === "dl") return { base: "rdx", part: "low8", width: 8 };
  if (name === "dh") return { base: "rdx", part: "high8", width: 8 };
  if (name === "rsi") return { base: "rsi", part: "full64", width: 64 };
  if (name === "esi") return { base: "rsi", part: "low32", width: 32 };
  if (name === "si") return { base: "rsi", part: "low16", width: 16 };
  if (name === "sil") return { base: "rsi", part: "low8", width: 8 };
  if (name === "rdi") return { base: "rdi", part: "full64", width: 64 };
  if (name === "edi") return { base: "rdi", part: "low32", width: 32 };
  if (name === "di") return { base: "rdi", part: "low16", width: 16 };
  if (name === "dil") return { base: "rdi", part: "low8", width: 8 };
  if (name === "rbp") return { base: "rbp", part: "full64", width: 64 };
  if (name === "ebp") return { base: "rbp", part: "low32", width: 32 };
  if (name === "bp") return { base: "rbp", part: "low16", width: 16 };
  if (name === "bpl") return { base: "rbp", part: "low8", width: 8 };
  if (name === "rsp") return { base: "rsp", part: "full64", width: 64 };
  if (name === "esp") return { base: "rsp", part: "low32", width: 32 };
  if (name === "sp") return { base: "rsp", part: "low16", width: 16 };
  if (name === "spl") return { base: "rsp", part: "low8", width: 8 };
  for (let i = 8; i <= 15; i++) {
    const r = "r" + String(i);
    if (name === r) return { base: r, part: "full64", width: 64 };
    if (name === r + "d") return { base: r, part: "low32", width: 32 };
    if (name === r + "w") return { base: r, part: "low16", width: 16 };
    if (name === r + "b") return { base: r, part: "low8", width: 8 };
  }
  return null;
}

function hexPad(n: number, digits: number): string {
  const s = (n >>> 0).toString(16);
  let pad = "";
  for (let i = s.length; i < digits; i++) pad += "0";
  return pad + s;
}

function bv64Hex(lo: number, hi: number): string {
  return "#x" + hexPad(hi, 8) + hexPad(lo, 8);
}

function bv64Int(n: number): string {
  // Handle signed 32-bit or safe non-negative integers up to 2^53 - 1
  if (n < 0) {
    const lo = n >>> 0;
    const hi = Math.floor(n / 4_294_967_296) >>> 0;
    return bv64Hex(lo, hi);
  }
  const lo = n % 4_294_967_296;
  const hi = Math.floor(n / 4_294_967_296) >>> 0;
  return bv64Hex(lo >>> 0, hi);
}

function bvLit(n: number, width: number): string {
  if (width === 64) return bv64Int(n);
  if (width === 32) return "#x" + hexPad(n >>> 0, 8);
  if (width === 16) return "#x" + hexPad(n & 0xffff, 4);
  if (width === 8) return "#x" + hexPad(n & 0xff, 2);
  if (width === 1) return (n & 1) !== 0 ? "#b1" : "#b0";
  return "(_ bv" + String(n >>> 0) + " " + String(width) + ")";
}

function bvIntMin(width: number): string {
  if (width === 8) return "#x80";
  if (width === 16) return "#x8000";
  if (width === 32) return "#x80000000";
  if (width === 64) return "#x8000000000000000";
  if (width === 65) return "(concat #b1 #x0000000000000000)";
  return "#x80000000000000000000000000000000";
}

function bvAllOnes(width: number): string {
  if (width === 8) return "#xff";
  if (width === 16) return "#xffff";
  if (width === 32) return "#xffffffff";
  if (width === 64) return "#xffffffffffffffff";
  if (width === 65) return "(concat #b1 #xffffffffffffffff)";
  return "#xffffffffffffffffffffffffffffffff";
}

function u65ToSmt(u: U65, sort: SpecSort, hex128?: string): string {
  if (sort === "u8") return "#x" + hexPad(u.lo & 0xff, 2);
  if (sort === "u16") return "#x" + hexPad(u.lo & 0xffff, 4);
  if (sort === "u32" || sort === "f32") return "#x" + hexPad(u.lo >>> 0, 8);
  if (sort === "u64" || sort === "f64") return bv64Hex(u.lo, u.hi);
  if (sort === "u128" || sort === "v128") {
    return "#x" + (hex128 !== undefined ? hex128 : "0000000000000000" + hexPad(u.hi >>> 0, 8) + hexPad(u.lo >>> 0, 8));
  }
  // u65: concat 1-bit + 64-bit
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

type ExecLoc =
  | { kind: "at"; offset: number }
  | { kind: "returned"; exitedViaCall?: boolean };

type RecordedMemAccess = {
  addr: string;
  width: number;
  /** Optional symbolic byte-count SMT expression (used by variable-length `repne scasb`). */
  widthExpr?: string;
  requiredAlign: number;
  write: boolean;
  /** Optional 64-bit opmask SMT expression for EVEX masked memory fault suppression. */
  maskExpr?: string;
  /** Element lane byte width when `maskExpr !== undefined`. */
  elemBytes?: number;
  /** When set, memory fault is suppressed if all low `broadcastMaskBits` of `maskExpr` are 0. */
  broadcastMaskBits?: number;
  declCount: number;
  defCount: number;
  pathSnapshot: string[];
};

const VEC_REG_LIST: readonly string[] = [
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
  "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];

const VEC_REG_LIST_32: readonly string[] = [
  ...VEC_REG_LIST,
  "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23",
  "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31",
];

function canonicalVecReg(name: string): string | null {
  if (name.startsWith("xmm") || name.startsWith("ymm") || name.startsWith("zmm")) {
    const n = Number.parseInt(name.slice(3), 10);
    if (Number.isInteger(n) && n >= 0 && n < 32) return "xmm" + String(n);
  }
  return null;
}

function bvZeroN(bits: number): string {
  if (bits % 4 === 0) return "#x" + "0".repeat(bits / 4);
  return "#b" + "0".repeat(bits);
}

type RecordedArmPrefix = {
  image_offset: number;
  arm: number;
  declCount: number;
  defCount: number;
  pathSnapshot: string[];
};

type ExactPrefixSnapshot = {
  declCount: number;
  defCount: number;
  pathLen: number;
};

const MAX_X64_JT_ARMS = MAX_JT_ARMS;
const MAX_X64_JT_SITES = 64;
const MAX_X64_JT_PINNED_BYTES = 4096;

type X64RoTableLemmaSpec = {
  va: number;
  byteLen: number;
  entrySize: number;
  entryFnName: string | null;
  byteFnName: string;
  byteFnDef: string;
  byteFnUsed: { used: boolean };
};

type X64MergedBranchWitness = {
  insns: number[];
  arms: ProofPathArm[];
  decls: string[];
  defs: string[];
  rodataLemmas: string[];
  path: string[];
};

type RecordedX64JumpTableCheck = {
  jmpOffset: number;
  targetBv: string;
  allowedTargetVas: readonly string[];
  declCount: number;
  defCount: number;
  roLemmaCount: number;
  pathSnapshot: string[];
};

type X64SmtJumpTableCtx = {
  codeVa: number;
  isPie: boolean;
  tablesByJmpOffset: Map<number, CertifiedJumpTable>;
};

function x64RelocVaExpr(va: number, isPie: boolean): string {
  return isPie ? "(bvadd s0_pie_base " + bv64Int(va) + ")" : bv64Int(va);
}

type SymState = {
  regs: Map<string, string>;
  /** Lazy vector register file (`null` on pure scalar routines for zero scalar receipt churn). */
  vecs: Map<string, string> | null;
  /** Bit-width of vector registers when `vecs !== null` (`128` SSE2/SSE4, `256` AVX2, `512` AVX-512). */
  vecBits: 0 | 128 | 256 | 512;
  /** Lazy AVX-512 opmask registers (`k0`..`k7`, `(_ BitVec 64)`), `null` on non-AVX-512 routines. */
  kregs: string[] | null;
  mem: string;
  cf: string;
  zf: string;
  sf: string;
  of: string;
  loc: ExecLoc;
  path: string[];
  decls: string[];
  defs: string[];
  memAccesses: RecordedMemAccess[];
  jumpTableChecks: RecordedX64JumpTableCheck[];
  roTableLemmas: readonly X64RoTableLemmaSpec[] | null;
  rodataLemmas: string[];
  codeVa: number | null;
  isPie: boolean;
  safetyObligations: string[];
  exactInsns: number[];
  exactArms: ProofPathArm[];
  exactArmPrefixes: RecordedArmPrefix[];
  approxArms: ProofPathArm[];
  overApproximated: boolean;
  exactSnapshot: ExactPrefixSnapshot | null;
  nextSym: { n: number };
  termBudget: { remaining: number };
  fpRoundingMode?: FpRoundingMode;
};

function chargeChars(budget: { remaining: number }, chars: number): boolean {
  budget.remaining -= chars;
  return budget.remaining >= 0;
}

function isAtomicTerm(expr: string): boolean {
  return expr.indexOf("(") < 0;
}

function freshUndefBool(s: SymState): string {
  const sym = "uf_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " Bool)";
  s.decls.push(decl);
  chargeChars(s.termBudget, decl.length);
  return sym;
}

function freshUndefBv(s: SymState, w: number): string {
  const sym = "ubv_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (_ BitVec " + String(w) + "))";
  s.decls.push(decl);
  chargeChars(s.termBudget, decl.length);
  return sym;
}

function bindBv(s: SymState, w: number, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const sym = "t_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (_ BitVec " + String(w) + "))";
  const def = "(= " + sym + " " + expr + ")";
  s.decls.push(decl);
  s.defs.push(def);
  chargeChars(s.termBudget, decl.length + def.length);
  return sym;
}

function bindBool(s: SymState, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const sym = "tb_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " Bool)";
  const def = "(= " + sym + " " + expr + ")";
  s.decls.push(decl);
  s.defs.push(def);
  chargeChars(s.termBudget, decl.length + def.length);
  return sym;
}

function bindMem(s: SymState, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const sym = "tm_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (Array (_ BitVec 64) (_ BitVec 8)))";
  const def = "(= " + sym + " " + expr + ")";
  s.decls.push(decl);
  s.defs.push(def);
  chargeChars(s.termBudget, decl.length + def.length);
  return sym;
}

function cloneState(st: SymState): SymState {
  const regs = new Map<string, string>();
  for (let i = 0; i < REG64_LIST.length; i++) {
    const r = REG64_LIST[i] as string;
    regs.set(r, st.regs.get(r) as string);
  }
  let vecs: Map<string, string> | null = null;
  if (st.vecs !== null) {
    vecs = new Map<string, string>();
    const list = st.vecBits === 512 ? VEC_REG_LIST_32 : VEC_REG_LIST;
    for (let i = 0; i < list.length; i++) {
      const vr = list[i] as string;
      vecs.set(vr, st.vecs.get(vr) as string);
    }
  }
  const kregs = st.kregs !== null ? st.kregs.slice() : null;
  return {
    regs,
    vecs,
    vecBits: st.vecBits,
    kregs,
    mem: st.mem,
    cf: st.cf,
    zf: st.zf,
    sf: st.sf,
    of: st.of,
    loc: st.loc,
    path: st.path.slice(),
    decls: st.decls.slice(),
    defs: st.defs.slice(),
    memAccesses: st.memAccesses.slice(),
    jumpTableChecks: st.jumpTableChecks.slice(),
    roTableLemmas: st.roTableLemmas,
    rodataLemmas: st.rodataLemmas.slice(),
    codeVa: st.codeVa,
    isPie: st.isPie,
    safetyObligations: st.safetyObligations.slice(),
    exactInsns: st.exactInsns.slice(),
    exactArms: st.exactArms.slice(),
    exactArmPrefixes: st.exactArmPrefixes.slice(),
    approxArms: st.approxArms.slice(),
    overApproximated: st.overApproximated,
    exactSnapshot: st.exactSnapshot,
    nextSym: st.nextSym,
    termBudget: st.termBudget,
    fpRoundingMode: st.fpRoundingMode,
  };
}

function freshState(
  prefix: string,
  pc: number,
  nextSym: { n: number },
  termBudget: { remaining: number },
  vecBits: 0 | 128 | 256 | 512 = 0,
  useKmask: boolean = false,
): { st: SymState; decls: string[] } {
  const regs = new Map<string, string>();
  const decls: string[] = [];
  for (let i = 0; i < REG64_LIST.length; i++) {
    const r = REG64_LIST[i] as string;
    const sym = prefix + "_" + r;
    regs.set(r, sym);
    decls.push("(declare-const " + sym + " (_ BitVec 64))");
  }
  let vecs: Map<string, string> | null = null;
  if (vecBits !== 0) {
    vecs = new Map<string, string>();
    const vPrefix = vecBits === 512 ? "zmm" : vecBits === 256 ? "ymm" : "xmm";
    const list = vecBits === 512 ? VEC_REG_LIST_32 : VEC_REG_LIST;
    for (let i = 0; i < list.length; i++) {
      const vr = list[i] as string;
      const sym = prefix + "_" + vPrefix + String(i);
      vecs.set(vr, sym);
      decls.push("(declare-const " + sym + " (_ BitVec " + String(vecBits) + "))");
    }
  }
  let kregs: string[] | null = null;
  if (useKmask || vecBits === 512) {
    kregs = [];
    for (let i = 0; i < 8; i++) {
      const sym = prefix + "_k" + String(i);
      kregs.push(sym);
      decls.push("(declare-const " + sym + " (_ BitVec 64))");
    }
  }
  const mem = prefix + "_mem";
  const cf = prefix + "_cf";
  const zf = prefix + "_zf";
  const sf = prefix + "_sf";
  const of = prefix + "_of";
  decls.push("(declare-const " + mem + " (Array (_ BitVec 64) (_ BitVec 8)))");
  decls.push("(declare-const " + cf + " Bool)");
  decls.push("(declare-const " + zf + " Bool)");
  decls.push("(declare-const " + sf + " Bool)");
  decls.push("(declare-const " + of + " Bool)");
  return {
    st: {
      regs,
      vecs,
      vecBits,
      kregs,
      mem,
      cf,
      zf,
      sf,
      of,
      loc: { kind: "at", offset: pc },
      path: [],
      decls: [],
      defs: [],
      memAccesses: [],
      jumpTableChecks: [],
      roTableLemmas: null,
      rodataLemmas: [],
      codeVa: null,
      isPie: false,
      safetyObligations: [],
      exactInsns: [],
      exactArms: [],
      exactArmPrefixes: [],
      approxArms: [],
      overApproximated: false,
      exactSnapshot: null,
      nextSym,
      termBudget,
    },
    decls,
  };
}

function readReg(st: SymState, name: string): string | null {
  const info = lookupSubReg(name);
  if (info === null) {
    if (st.vecs !== null && (name.startsWith("xmm") || name.startsWith("ymm") || name.startsWith("zmm"))) {
      const mb = name.match(/^(?:xmm|ymm|zmm)(\d+)_b(\d+)$/);
      if (mb !== null) {
        const vIdx = Number(mb[1]);
        const lane = Number(mb[2]);
        const vSym = st.vecs.get("xmm" + String(vIdx));
        if (vSym !== undefined && lane >= 0 && (lane + 1) * 8 <= st.vecBits) {
          return "((_ extract " + String(lane * 8 + 7) + " " + String(lane * 8) + ") " + vSym + ")";
        }
      }
      const mq = name.match(/^(?:xmm|ymm|zmm)(\d+)_q(\d+)$/);
      if (mq !== null) {
        const vIdx = Number(mq[1]);
        const lane = Number(mq[2]);
        const vSym = st.vecs.get("xmm" + String(vIdx));
        if (vSym !== undefined && lane >= 0 && (lane + 1) * 64 <= st.vecBits) {
          return "((_ extract " + String(lane * 64 + 63) + " " + String(lane * 64) + ") " + vSym + ")";
        }
      }
      const md = name.match(/^(?:xmm|ymm|zmm)(\d+)_d(\d+)$/);
      if (md !== null) {
        const vIdx = Number(md[1]);
        const lane = Number(md[2]);
        const vSym = st.vecs.get("xmm" + String(vIdx));
        if (vSym !== undefined && lane >= 0 && (lane + 1) * 32 <= st.vecBits) {
          return "((_ extract " + String(lane * 32 + 31) + " " + String(lane * 32) + ") " + vSym + ")";
        }
      }
      const mx = name.match(/^xmm(\d+)$/);
      if (mx !== null) {
        const vSym = st.vecs.get("xmm" + String(Number(mx[1])));
        if (vSym !== undefined) {
          return st.vecBits === 128 ? vSym : "((_ extract 127 0) " + vSym + ")";
        }
      }
    }
    return null;
  }
  const full = st.regs.get(info.base) as string;
  if (info.part === "full64") return full;
  if (info.part === "low32") return "((_ extract 31 0) " + full + ")";
  if (info.part === "low16") return "((_ extract 15 0) " + full + ")";
  if (info.part === "low8") return "((_ extract 7 0) " + full + ")";
  return "((_ extract 15 8) " + full + ")";
}

function writeReg(st: SymState, name: string, val: string): boolean {
  const info = lookupSubReg(name);
  if (info === null) return false;
  const old = st.regs.get(info.base) as string;
  let nextVal: string;
  if (info.part === "full64") {
    nextVal = val;
  } else if (info.part === "low32") {
    nextVal = "((_ zero_extend 32) " + val + ")";
  } else if (info.part === "low16") {
    nextVal = "(concat ((_ extract 63 16) " + old + ") " + val + ")";
  } else if (info.part === "low8") {
    nextVal = "(concat ((_ extract 63 8) " + old + ") " + val + ")";
  } else {
    nextVal = "(concat ((_ extract 63 16) " + old + ") " + val + " ((_ extract 7 0) " + old + "))";
  }
  st.regs.set(info.base, bindBv(st, 64, nextVal));
  return true;
}

function calcAddr(st: SymState, m: IrAddr): string | null {
  return calcIrAddr(st, m);
}

function attachX64RoTableLemmas(s: SymState, boundAddr: string, width: number): void {
  const specs = s.roTableLemmas;
  if (specs === null) return;
  for (let i = 0; i < specs.length; i++) {
    const tbl = specs[i] as X64RoTableLemmaSpec;
    const tLo = x64RelocVaExpr(tbl.va, s.isPie);
    const tHi = x64RelocVaExpr(tbl.va + tbl.byteLen, s.isPie);
    const endAddr = "(bvadd " + boundAddr + " " + bv64Int(width) + ")";
    const noWrap = "(bvuge " + endAddr + " " + boundAddr + ")";
    const off = "(bvsub " + boundAddr + " " + tLo + ")";
    if (tbl.entryFnName !== null && width === tbl.entrySize && (width === 4 || width === 8)) {
      const shift = width === 4 ? 2 : 3;
      const alignHi = width === 4 ? "1" : "2";
      const alignZero = width === 4 ? "#b00" : "#b000";
      const aligned = "(= ((_ extract " + alignHi + " 0) " + off + ") " + alignZero + ")";
      const cond =
        "(and " + noWrap + " (bvuge " + boundAddr + " " + tLo + ") (bvule " + endAddr + " " + tHi +
        ") " + aligned + ")";
      const idxExpr = "(bvlshr " + off + " " + bv64Int(shift) + ")";
      const s0Load = loadMem("s0_mem", boundAddr, width);
      const lemma = "(=> " + cond + " (= " + s0Load + " (" + tbl.entryFnName + " " + idxExpr + ")))";
      s.rodataLemmas.push(lemma);
      chargeChars(s.termBudget, lemma.length);
      // Fallback byte lemmas for unaligned 4-/8-byte reads overlapping `[tLo, tHi)`.
      tbl.byteFnUsed.used = true;
      const notAligned = "(not " + aligned + ")";
      for (let b = 0; b < width; b++) {
        const ab = b === 0 ? boundAddr : "(bvadd " + boundAddr + " " + bv64Int(b) + ")";
        const bCond = "(and " + notAligned + " (bvuge " + ab + " " + tLo + ") (bvult " + ab + " " + tHi + "))";
        const bLemma = "(=> " + bCond + " (= (select s0_mem " + ab + ") (" + tbl.byteFnName + " (bvsub " + ab + " " + tLo + "))))";
        s.rodataLemmas.push(bLemma);
        chargeChars(s.termBudget, bLemma.length);
      }
    } else {
      tbl.byteFnUsed.used = true;
      for (let b = 0; b < width; b++) {
        const ab = b === 0 ? boundAddr : "(bvadd " + boundAddr + " " + bv64Int(b) + ")";
        const cond = "(and (bvuge " + ab + " " + tLo + ") (bvult " + ab + " " + tHi + "))";
        const lemma = "(=> " + cond + " (= (select s0_mem " + ab + ") (" + tbl.byteFnName + " (bvsub " + ab + " " + tLo + "))))";
        s.rodataLemmas.push(lemma);
        chargeChars(s.termBudget, lemma.length);
      }
    }
  }
}

function loadMem(mem: string, addr: string, nb: number): string {
  if (nb === 1) return "(select " + mem + " " + addr + ")";
  let out = "(select " + mem + " (bvadd " + addr + " " + bv64Int(nb - 1) + "))";
  for (let i = nb - 2; i >= 0; i--) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + bv64Int(i) + ")";
    out = "(concat " + out + " (select " + mem + " " + a + "))";
  }
  return out;
}

function storeMem(mem: string, addr: string, val: string, nb: number): string {
  let cur = mem;
  for (let i = 0; i < nb; i++) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + bv64Int(i) + ")";
    const b = nb === 1 ? val : "((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + val + ")";
    cur = "(store " + cur + " " + a + " " + b + ")";
  }
  return cur;
}

function setFlagsAdd(st: SymState, aRaw: string, bRaw: string, rRaw: string, w: number): void {
  const a = bindBv(st, w, aRaw);
  const b = bindBv(st, w, bRaw);
  const r = bindBv(st, w, rRaw);
  const sumExt = "(bvadd ((_ zero_extend 1) " + a + ") ((_ zero_extend 1) " + b + "))";
  st.cf = bindBool(st, "(= ((_ extract " + String(w) + " " + String(w) + ") " + sumExt + ") #b1)");
  st.zf = bindBool(st, "(= " + r + " " + bvLit(0, w) + ")");
  st.sf = bindBool(st, "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ") #b1)");
  const sa = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + a + ")";
  const sb = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + b + ")";
  const sr = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";
  st.of = bindBool(st, "(and (= " + sa + " " + sb + ") (not (= " + sr + " " + sa + ")))");
}

function setFlagsSub(st: SymState, aRaw: string, bRaw: string, rRaw: string, w: number): void {
  const a = bindBv(st, w, aRaw);
  const b = bindBv(st, w, bRaw);
  const r = bindBv(st, w, rRaw);
  st.cf = bindBool(st, "(bvult " + a + " " + b + ")");
  st.zf = bindBool(st, "(= " + r + " " + bvLit(0, w) + ")");
  st.sf = bindBool(st, "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ") #b1)");
  const sa = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + a + ")";
  const sb = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + b + ")";
  const sr = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";
  st.of = bindBool(st, "(and (not (= " + sa + " " + sb + ")) (not (= " + sr + " " + sa + ")))");
}

function setFlagsLogic(st: SymState, rRaw: string, w: number): void {
  const r = bindBv(st, w, rRaw);
  st.cf = "false";
  st.of = "false";
  st.zf = bindBool(st, "(= " + r + " " + bvLit(0, w) + ")");
  st.sf = bindBool(st, "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ") #b1)");
}

function evalCond(st: SymState, cond: string): string | null {
  if (cond === "e" || cond === "z") return st.zf;
  if (cond === "ne" || cond === "nz") return "(not " + st.zf + ")";
  if (cond === "b" || cond === "c" || cond === "nae") return st.cf;
  if (cond === "ae" || cond === "nb" || cond === "nc") return "(not " + st.cf + ")";
  if (cond === "be" || cond === "na") return "(or " + st.cf + " " + st.zf + ")";
  if (cond === "a" || cond === "nbe") return "(and (not " + st.cf + ") (not " + st.zf + "))";
  if (cond === "s") return st.sf;
  if (cond === "ns") return "(not " + st.sf + ")";
  if (cond === "o") return st.of;
  if (cond === "no") return "(not " + st.of + ")";
  if (cond === "l" || cond === "nge") return "(not (= " + st.sf + " " + st.of + "))";
  if (cond === "ge" || cond === "nl") return "(= " + st.sf + " " + st.of + ")";
  if (cond === "le" || cond === "ng") return "(or " + st.zf + " (not (= " + st.sf + " " + st.of + ")))";
  if (cond === "g" || cond === "nle") return "(and (not " + st.zf + ") (= " + st.sf + " " + st.of + "))";
  return null;
}

function u64ToBvLit(w: U64Word, width: number): string {
  const lo = w.lo >>> 0;
  const hi = w.hi >>> 0;
  if (width === 8) return "#x" + (lo & 0xff).toString(16).padStart(2, "0");
  if (width === 16) return "#x" + (lo & 0xffff).toString(16).padStart(4, "0");
  if (width === 32) return "#x" + lo.toString(16).padStart(8, "0");
  return "#x" + hi.toString(16).padStart(8, "0") + lo.toString(16).padStart(8, "0");
}

function readIrPlace(st: SymState, place: IrRegPlace): string | null {
  const full = st.regs.get(place.reg);
  if (full === undefined) return null;
  if (place.sub === "full64") return full;
  if (place.sub === "low32") return "((_ extract 31 0) " + full + ")";
  if (place.sub === "low16") return "((_ extract 15 0) " + full + ")";
  if (place.sub === "low8") {
    const pfx = "(= " + full + " (concat ((_ extract 63 8) ";
    for (let i = st.defs.length - 1; i >= 0; i--) {
      const df = st.defs[i] as string;
      if (df.startsWith(pfx) && df.endsWith("))")) {
        const closeOld = df.indexOf(") ", pfx.length);
        if (closeOld > pfx.length) {
          return df.slice(closeOld + 2, df.length - 2);
        }
      }
    }
    return "((_ extract 7 0) " + full + ")";
  }
  return "((_ extract 15 8) " + full + ")";
}

function writeIrPlace(st: SymState, place: IrRegPlace, val: string): boolean {
  const old = st.regs.get(place.reg);
  if (old === undefined) return false;
  let nextVal: string;
  if (place.sub === "full64") {
    nextVal = val;
  } else if (place.sub === "low32") {
    nextVal = "((_ zero_extend 32) " + val + ")";
  } else if (place.sub === "low16") {
    nextVal = "(concat ((_ extract 63 16) " + old + ") " + val + ")";
  } else if (place.sub === "low8") {
    nextVal = "(concat ((_ extract 63 8) " + old + ") " + val + ")";
  } else {
    nextVal = "(concat ((_ extract 63 16) " + old + ") " + val + " ((_ extract 7 0) " + old + "))";
  }
  st.regs.set(place.reg, bindBv(st, 64, nextVal));
  return true;
}

function calcIrAddr(st: SymState, a: IrAddr): string | null {
  if (a.ripRelative) {
    if (st.codeVa === null) return null;
    const va = st.codeVa + a.nextOffset + a.disp;
    if (!Number.isSafeInteger(va) || va < 0) return null;
    return x64RelocVaExpr(va, st.isPie);
  }
  const terms: string[] = [];
  if (a.base !== null) {
    const bv = st.regs.get(a.base);
    if (bv === undefined) return null;
    terms.push(bv);
  }
  if (a.index !== null) {
    const iv = st.regs.get(a.index);
    if (iv === undefined) return null;
    terms.push(a.scale === 1 ? iv : "(bvmul " + iv + " " + bv64Int(a.scale) + ")");
  }
  if (a.disp !== 0 || terms.length === 0) {
    terms.push(bv64Int(a.disp));
  }
  let acc = terms[0] as string;
  for (let i = 1; i < terms.length; i++) {
    acc = "(bvadd " + acc + " " + (terms[i] as string) + ")";
  }
  return acc;
}

function extendCountBv(raw: string, fromWidth: number, toWidth: number): string {
  if (fromWidth === toWidth) return raw;
  if (fromWidth < toWidth) return "((_ zero_extend " + String(toWidth - fromWidth) + ") " + raw + ")";
  return "((_ extract " + String(toWidth - 1) + " 0) " + raw + ")";
}

function irExprWidth(expr: IrExpr): number {
  switch (expr.kind) {
    case "const":
    case "tmp":
    case "lea":
    case "unop":
    case "binop":
    case "select":
      return expr.width;
    case "reg":
      return expr.place.width;
    case "load":
      return expr.width * 8;
    case "zext":
    case "sext":
      return expr.toWidth;
    case "cond":
      return 8;
    case "vecToGpr":
      return expr.bits;
    case "vecMovemask":
      return 32;
    case "maskToGpr":
      return expr.gprWidth;
    case "bzhi":
    case "popcnt":
    case "crc32":
    case "bitscan":
    case "bmiUnary":
      return expr.width;
  }
}

function concatMsbToLsb(partsMsbFirst: readonly string[]): string {
  if (partsMsbFirst.length === 1) return partsMsbFirst[0] as string;
  let acc = partsMsbFirst[0] as string;
  for (let i = 1; i < partsMsbFirst.length; i++) {
    acc = "(concat " + acc + " " + (partsMsbFirst[i] as string) + ")";
  }
  return acc;
}

function extractLane(v: string, laneBits: number, idx: number): string {
  const lo = idx * laneBits;
  const hi = lo + laneBits - 1;
  return "((_ extract " + String(hi) + " " + String(lo) + ") " + v + ")";
}

function loadMemBytesLe(mem: string, addr: string, bytes: number): string {
  const parts: string[] = [];
  for (let i = bytes - 1; i >= 0; i--) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + bv64Int(i) + ")";
    parts.push("(select " + mem + " " + a + ")");
  }
  return concatMsbToLsb(parts);
}

function storeMemBytesLe(mem: string, addr: string, val: string, bytes: number): string {
  let m = mem;
  for (let i = 0; i < bytes; i++) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + bv64Int(i) + ")";
    const b = extractLane(val, 8, i);
    m = "(store " + m + " " + a + " " + b + ")";
  }
  return m;
}

function smtBitscanIndex(dir: "bsf" | "bsr" | "tzcnt" | "lzcnt", w: 16 | 32 | 64, x: string): string {
  if (dir === "bsf" || dir === "tzcnt") {
    let acc = bvLit(dir === "tzcnt" ? w : 0, w);
    for (let i = w - 1; i >= 0; i--) {
      acc = "(ite (= ((_ extract " + String(i) + " " + String(i) + ") " + x + ") #b1) " + bvLit(i, w) + " " + acc + ")";
    }
    return acc;
  }
  if (dir === "lzcnt") {
    let acc = bvLit(w, w);
    for (let i = 0; i < w; i++) {
      acc = "(ite (= ((_ extract " + String(i) + " " + String(i) + ") " + x + ") #b1) " + bvLit(w - 1 - i, w) + " " + acc + ")";
    }
    return acc;
  }
  let acc = bvLit(0, w);
  for (let i = 0; i < w; i++) {
    acc = "(ite (= ((_ extract " + String(i) + " " + String(i) + ") " + x + ") #b1) " + bvLit(i, w) + " " + acc + ")";
  }
  return acc;
}

function readVecReg(s: SymState, reg: string, width: IrVecWidth): string | null {
  if (s.vecs === null) return null;
  const key = canonicalVecReg(reg);
  if (key === null) return null;
  const full = s.vecs.get(key);
  if (full === undefined) return null;
  if (s.vecBits === width) return full;
  if (s.vecBits > width) return "((_ extract " + String(width - 1) + " 0) " + full + ")";
  return null;
}

function writeVecReg(
  s: SymState,
  reg: string,
  width: IrVecWidth,
  preserveUpper128: boolean,
  val: string,
  maskReg?: number,
  zeroing?: boolean,
  elemBits?: 8 | 16 | 32 | 64,
): boolean {
  if (s.vecs === null) return false;
  const key = canonicalVecReg(reg);
  if (key === null) return false;
  const prev = s.vecs.get(key);
  if (prev === undefined) return false;

  let maskedVal = bindBv(s, width, val);
  if (maskReg !== undefined && maskReg >= 1 && maskReg <= 7) {
    if (s.kregs === null) return false;
    const kTerm = s.kregs[maskReg] as string;
    const lb = elemBits ?? 8;
    const nLanes = width / lb;
    const prevSlice = s.vecBits === width ? prev : "((_ extract " + String(width - 1) + " 0) " + prev + ")";
    const zeroLane = bvLit(0, lb);
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const bit = "(= ((_ extract " + String(i) + " " + String(i) + ") " + kTerm + ") #b1)";
      const resLane = extractLane(maskedVal, lb, i);
      const inactiveLane = zeroing === true ? zeroLane : extractLane(prevSlice, lb, i);
      parts.push("(ite " + bit + " " + resLane + " " + inactiveLane + ")");
    }
    maskedVal = bindBv(s, width, concatMsbToLsb(parts));
  }

  if (s.vecBits === width) {
    s.vecs.set(key, maskedVal);
    return true;
  }
  if (s.vecBits > width) {
    if (width === 128 && preserveUpper128) {
      s.vecs.set(key, bindBv(s, s.vecBits, "(concat ((_ extract " + String(s.vecBits - 1) + " 128) " + prev + ") " + maskedVal + ")"));
    } else {
      s.vecs.set(key, bindBv(s, s.vecBits, "((_ zero_extend " + String(s.vecBits - width) + ") " + maskedVal + ")"));
    }
    return true;
  }
  return false;
}

function smtClampSigned(val: string, srcBits: number, dstBits: number, minSigned: number, maxSigned: number): string {
  const minLit = minSigned >= 0 ? bvLit(minSigned, srcBits) : "(bvneg " + bvLit(-minSigned, srcBits) + ")";
  const maxLit = bvLit(maxSigned, srcBits);
  const clamped = "(ite (bvslt " + val + " " + minLit + ") " + minLit + " (ite (bvsgt " + val + " " + maxLit + ") " + maxLit + " " + val + "))";
  return "((_ extract " + String(dstBits - 1) + " 0) " + clamped + ")";
}

function smtVecShiftLanes(
  s: SymState,
  dir: "shl" | "shr" | "sar",
  width: IrVecWidth,
  laneBits: 16 | 32 | 64,
  a: string,
  cnt64: string,
): string {
  const nLanes = width / laneBits;
  const zeroLane = bvLit(0, laneBits);
  const allOnes = laneBits === 64 ? bv64Hex(0xffffffff, 0xffffffff) : bvLit(laneBits === 16 ? 0xffff : 0xffffffff, laneBits);
  const limit64 = bv64Int(laneBits);
  const sat = bindBool(s, "(bvuge " + cnt64 + " " + limit64 + ")");
  const cntLane = bindBv(s, laneBits, laneBits === 64 ? cnt64 : "((_ extract " + String(laneBits - 1) + " 0) " + cnt64 + ")");
  const bvOp = dir === "shl" ? "bvshl" : dir === "shr" ? "bvlshr" : "bvashr";
  const parts: string[] = [];
  for (let i = nLanes - 1; i >= 0; i--) {
    const lane = extractLane(a, laneBits, i);
    const shifted = "(" + bvOp + " " + lane + " " + cntLane + ")";
    if (dir === "sar") {
      const signFill = "(ite (= ((_ extract " + String(laneBits - 1) + " " + String(laneBits - 1) + ") " + lane + ") #b1) " + allOnes + " " + zeroLane + ")";
      parts.push("(ite " + sat + " " + signFill + " " + shifted + ")");
    } else {
      parts.push("(ite " + sat + " " + zeroLane + " " + shifted + ")");
    }
  }
  return bindBv(s, width, concatMsbToLsb(parts));
}

/**
 * True when a vector expression reads or produces 256-bit state, so the prover needs the
 * 256-bit vector model even when every destination register is 128 bits wide (a
 * `vextracti128` writes an xmm but reads a ymm).
 */
function vecRegIdxNum(name: string): number {
  if (name.startsWith("xmm") || name.startsWith("ymm") || name.startsWith("zmm")) {
    const n = Number.parseInt(name.slice(3), 10);
    return Number.isInteger(n) && n >= 0 && n < 32 ? n : -1;
  }
  return -1;
}

function vecExprNeedsYmm256(expr: IrVecExpr): boolean {
  switch (expr.kind) {
    case "vecReg":
      return expr.width === 256 || expr.width === 512 || vecRegIdxNum(expr.reg) >= 16;
    case "vecLoad":
      return expr.bytes === 32 || expr.bytes === 64;
    case "vecFromGpr":
      return false;
    case "vecBinOp":
      return expr.width >= 256 || vecExprNeedsYmm256(expr.a) || vecExprNeedsYmm256(expr.b);
    case "vecImmOp":
      return expr.width >= 256 || vecExprNeedsYmm256(expr.a);
    case "vecBinImmOp":
      return expr.width >= 256 || vecExprNeedsYmm256(expr.a) || vecExprNeedsYmm256(expr.b);
    case "vecBroadcast":
    case "vecZxwd":
      return expr.width >= 256 || vecExprNeedsYmm256(expr.a);
    case "vecDpbusd":
      return expr.width >= 256 || vecExprNeedsYmm256(expr.acc) || vecExprNeedsYmm256(expr.a) || vecExprNeedsYmm256(expr.b);
    case "vecBroadcastGpr":
      return expr.width >= 256;
    case "vecExtract128":
      return true;
  }
}

function vecExprNeedsZmm512(expr: IrVecExpr): boolean {
  switch (expr.kind) {
    case "vecReg":
      return expr.width === 512 || vecRegIdxNum(expr.reg) >= 16;
    case "vecLoad":
      return expr.bytes === 64 || (expr.maskReg !== undefined && expr.maskReg >= 1);
    case "vecFromGpr":
      return false;
    case "vecBinOp":
    case "vecBinImmOp":
      return expr.width === 512 || vecExprNeedsZmm512(expr.a) || vecExprNeedsZmm512(expr.b);
    case "vecDpbusd":
      return expr.width === 512 || vecExprNeedsZmm512(expr.acc) || vecExprNeedsZmm512(expr.a) || vecExprNeedsZmm512(expr.b);
    case "vecImmOp":
    case "vecBroadcast":
    case "vecZxwd":
      return expr.width === 512 || vecExprNeedsZmm512(expr.a);
    case "vecBroadcastGpr":
      return expr.width === 512;
    case "vecExtract128":
      return vecExprNeedsZmm512(expr.a);
  }
}

function loadMemBytesLeMasked(
  mem: string,
  addr: string,
  bytes: number,
  kTerm: string,
  elemBytes: number,
): string {
  const nLanes = bytes / elemBytes;
  const zeroLane = bvLit(0, elemBytes * 8);
  const parts: string[] = [];
  for (let i = nLanes - 1; i >= 0; i--) {
    const bit = "(= ((_ extract " + String(i) + " " + String(i) + ") " + kTerm + ") #b1)";
    const laneAddr = i === 0 ? addr : "(bvadd " + addr + " " + bv64Int(i * elemBytes) + ")";
    const laneVal = loadMemBytesLe(mem, laneAddr, elemBytes);
    parts.push("(ite " + bit + " " + laneVal + " " + zeroLane + ")");
  }
  return concatMsbToLsb(parts);
}

function storeMemBytesLeMasked(
  s: SymState,
  mem: string,
  addr: string,
  val: string,
  bytes: number,
  kTerm: string,
  elemBytes: number,
): string {
  const nLanes = bytes / elemBytes;
  let m = mem;
  for (let i = 0; i < nLanes; i++) {
    const bit = "(= ((_ extract " + String(i) + " " + String(i) + ") " + kTerm + ") #b1)";
    for (let b = 0; b < elemBytes; b++) {
      const byteOff = i * elemBytes + b;
      const a = byteOff === 0 ? addr : "(bvadd " + addr + " " + bv64Int(byteOff) + ")";
      const srcByte = extractLane(val, 8, byteOff);
      m = bindMem(s, "(store " + m + " " + a + " (ite " + bit + " " + srcByte + " (select " + m + " " + a + ")))");
    }
  }
  return m;
}

function lowerVecExpr(
  s: SymState,
  preFlags: SymState,
  tmps: Map<number, string>,
  expr: IrVecExpr,
): string | null {
  switch (expr.kind) {
    case "vecReg":
      return readVecReg(s, expr.reg, expr.width);
    case "vecLoad": {
      const addr = calcIrAddr(s, expr.addr);
      if (addr === null) return null;
      const boundAddr = bindBv(s, 64, addr);
      const hasMask = expr.maskReg !== undefined && expr.maskReg >= 1 && expr.maskReg <= 7;
      let maskExpr: string | undefined;
      let elemBytes: number | undefined;
      if (hasMask) {
        if (s.kregs === null) return null;
        maskExpr = s.kregs[expr.maskReg as number] as string;
        elemBytes = (expr.elemBits ?? 8) / 8;
      }
      let broadcastMaskBits = hasMask ? expr.broadcastMaskBits : undefined;
      // Multi-element masked broadcast (e.g. `vbroadcasti32x4`: 4 source dwords replicated across
      // 8 or 16 destination dwords): hardware suppresses faults per source dword `d` whenever no
      // destination lane `j ≡ d (mod srcLanes)` is active. Fold the destination mask in `srcLanes`-bit
      // strides so per-lane load and bounds emission match hardware exactly.
      if (maskExpr !== undefined && elemBytes !== undefined && broadcastMaskBits !== undefined) {
        const srcLanes = expr.bytes / elemBytes;
        if (srcLanes > 1 && broadcastMaskBits >= srcLanes && broadcastMaskBits % srcLanes === 0) {
          let folded = "((_ extract " + String(srcLanes - 1) + " 0) " + maskExpr + ")";
          for (let base = srcLanes; base < broadcastMaskBits; base += srcLanes) {
            const hi = base + srcLanes - 1;
            folded = "(bvor " + folded + " ((_ extract " + String(hi) + " " + String(base) + ") " + maskExpr + "))";
          }
          maskExpr = bindBv(s, 64, "((_ zero_extend " + String(64 - srcLanes) + ") " + folded + ")");
          broadcastMaskBits = undefined;
        }
      }
      s.memAccesses.push({
        addr: boundAddr,
        width: expr.bytes,
        requiredAlign: 1,
        write: false,
        maskExpr,
        elemBytes,
        broadcastMaskBits,
        declCount: s.decls.length,
        defCount: s.defs.length,
        pathSnapshot: s.path.slice(),
      });
      if (s.roTableLemmas !== null) attachX64RoTableLemmas(s, boundAddr, expr.bytes);
      const rawBits = expr.bytes * 8;
      let raw: string;
      if (maskExpr !== undefined && broadcastMaskBits !== undefined) {
        const activeSlice =
          broadcastMaskBits === 64 ? maskExpr : "((_ extract " + String(broadcastMaskBits - 1) + " 0) " + maskExpr + ")";
        const anyActive = "(not (= " + activeSlice + " " + bvZeroN(broadcastMaskBits) + "))";
        raw = "(ite " + anyActive + " " + loadMemBytesLe(s.mem, boundAddr, expr.bytes) + " " + bvZeroN(rawBits) + ")";
      } else if (maskExpr !== undefined && elemBytes !== undefined) {
        raw = loadMemBytesLeMasked(s.mem, boundAddr, expr.bytes, maskExpr, elemBytes);
      } else {
        raw = loadMemBytesLe(s.mem, boundAddr, expr.bytes);
      }
      if (rawBits === 128 || rawBits === 256 || rawBits === 512) return bindBv(s, rawBits, raw);
      return bindBv(s, 128, "((_ zero_extend " + String(128 - rawBits) + ") " + raw + ")");
    }
    case "vecFromGpr": {
      const v = lowerIrExpr(s, preFlags, tmps, expr.expr);
      if (v === null) return null;
      return bindBv(s, 128, "((_ zero_extend " + String(128 - expr.bits) + ") " + v + ")");
    }
    case "vecBroadcastGpr": {
      const vRaw = lowerIrExpr(s, preFlags, tmps, expr.val);
      if (vRaw === null) return null;
      const vW = irExprWidth(expr.val);
      const lane = vW === expr.laneBits ? bindBv(s, expr.laneBits, vRaw) : bindBv(s, expr.laneBits, "((_ extract " + String(expr.laneBits - 1) + " 0) " + vRaw + ")");
      const nLanes = expr.width / expr.laneBits;
      const parts: string[] = [];
      for (let i = 0; i < nLanes; i++) parts.push(lane);
      return bindBv(s, expr.width, concatMsbToLsb(parts));
    }
    case "vecZxwd": {
      const srcW: IrVecWidth = expr.width === 512 ? 256 : 128;
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      if (aRaw === null) return null;
      const a = bindBv(s, srcW, aRaw);
      const nLanes = expr.width / 32;
      const parts: string[] = [];
      for (let i = nLanes - 1; i >= 0; i--) {
        parts.push("((_ zero_extend 16) " + extractLane(a, 16, i) + ")");
      }
      return bindBv(s, expr.width, concatMsbToLsb(parts));
    }
    case "vecDpbusd": {
      const accRaw = lowerVecExpr(s, preFlags, tmps, expr.acc);
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      const bRaw = lowerVecExpr(s, preFlags, tmps, expr.b);
      if (accRaw === null || aRaw === null || bRaw === null) return null;
      const acc = bindBv(s, expr.width, accRaw);
      const a = bindBv(s, expr.width, aRaw);
      const b = bindBv(s, expr.width, bRaw);
      const nLanes = expr.width / 32;
      const parts: string[] = [];
      for (let i = nLanes - 1; i >= 0; i--) {
        let sum = extractLane(acc, 32, i);
        for (let k = 0; k < 4; k++) {
          const u = "((_ zero_extend 24) " + extractLane(a, 8, i * 4 + k) + ")";
          const sv = "((_ sign_extend 24) " + extractLane(b, 8, i * 4 + k) + ")";
          sum = "(bvadd " + sum + " (bvmul " + u + " " + sv + "))";
        }
        parts.push(bindBv(s, 32, sum));
      }
      return bindBv(s, expr.width, concatMsbToLsb(parts));
    }
    case "vecImmOp": {
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      if (aRaw === null) return null;
      const a = bindBv(s, expr.width, aRaw);
      const imm = expr.imm & 0xff;
      if (expr.op === "shl_imm") return smtVecShiftLanes(s, "shl", expr.width, expr.laneBits as 16 | 32 | 64, a, bv64Int(imm));
      if (expr.op === "shr_imm") return smtVecShiftLanes(s, "shr", expr.width, expr.laneBits as 16 | 32 | 64, a, bv64Int(imm));
      if (expr.op === "sar_imm") return smtVecShiftLanes(s, "sar", expr.width, expr.laneBits as 16 | 32 | 64, a, bv64Int(imm));
      if (expr.op === "shl_bytes" || expr.op === "shr_bytes") {
        const chunks = expr.width / 128;
        const chunkTerms: string[] = [];
        const zero8 = bvLit(0, 8);
        for (let c = chunks - 1; c >= 0; c--) {
          const base = c * 16;
          const bytesMsb: string[] = [];
          for (let i = 15; i >= 0; i--) {
            const srcIdx = expr.op === "shl_bytes" ? i - imm : i + imm;
            if (srcIdx >= 0 && srcIdx < 16) bytesMsb.push(extractLane(a, 8, base + srcIdx));
            else bytesMsb.push(zero8);
          }
          chunkTerms.push(concatMsbToLsb(bytesMsb));
        }
        return bindBv(s, expr.width, concatMsbToLsb(chunkTerms));
      }
      if (expr.op === "pshufd") {
        const chunks = expr.width / 128;
        const parts: string[] = [];
        for (let c = chunks - 1; c >= 0; c--) {
          for (let i = 3; i >= 0; i--) {
            const sel = (imm >>> (i * 2)) & 3;
            parts.push(extractLane(a, 32, c * 4 + sel));
          }
        }
        return bindBv(s, expr.width, concatMsbToLsb(parts));
      }
      if (expr.op === "pshuflw") {
        const chunks = expr.width / 128;
        const parts: string[] = [];
        for (let c = chunks - 1; c >= 0; c--) {
          for (let i = 7; i >= 4; i--) parts.push(extractLane(a, 16, c * 8 + i));
          for (let i = 3; i >= 0; i--) {
            const sel = (imm >>> (i * 2)) & 3;
            parts.push(extractLane(a, 16, c * 8 + sel));
          }
        }
        return bindBv(s, expr.width, concatMsbToLsb(parts));
      }
      if (expr.op === "pshufhw") {
        const chunks = expr.width / 128;
        const parts: string[] = [];
        for (let c = chunks - 1; c >= 0; c--) {
          for (let i = 3; i >= 0; i--) {
            const sel = (imm >>> (i * 2)) & 3;
            parts.push(extractLane(a, 16, c * 8 + 4 + sel));
          }
          for (let i = 3; i >= 0; i--) parts.push(extractLane(a, 16, c * 8 + i));
        }
        return bindBv(s, expr.width, concatMsbToLsb(parts));
      }
      if (expr.op === "permq") {
        const parts: string[] = [];
        for (let i = 3; i >= 0; i--) {
          const sel = (imm >>> (i * 2)) & 3;
          parts.push(extractLane(a, 64, sel));
        }
        return bindBv(s, 256, concatMsbToLsb(parts));
      }
      return null;
    }
    case "vecBinImmOp": {
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      const bRaw = lowerVecExpr(s, preFlags, tmps, expr.b);
      if (aRaw === null || bRaw === null) return null;
      const w = expr.width;
      const a = bindBv(s, w, aRaw);
      const b = bindBv(s, expr.op === "inserti128" ? 128 : w, bRaw);
      const imm = expr.imm & 0xff;
      if (expr.op === "palignr") {
        const chunks = w / 128;
        const parts: string[] = [];
        const zero8 = bvLit(0, 8);
        for (let c = chunks - 1; c >= 0; c--) {
          const base = c * 16;
          for (let i = 15; i >= 0; i--) {
            const idx = i + imm;
            if (idx < 16) parts.push(extractLane(b, 8, base + idx));
            else if (idx < 32) parts.push(extractLane(a, 8, base + (idx - 16)));
            else parts.push(zero8);
          }
        }
        return bindBv(s, w, concatMsbToLsb(parts));
      }
      if (expr.op === "perm2i128") {
        const zero128 = "(_ bv0 128)";
        const pick = (sel: number): string => {
          if ((sel & 8) !== 0) return zero128;
          const src = (sel & 2) === 0 ? a : b;
          return (sel & 1) === 0 ? "((_ extract 127 0) " + src + ")" : "((_ extract 255 128) " + src + ")";
        };
        return bindBv(s, 256, "(concat " + pick((imm >>> 4) & 0x0f) + " " + pick(imm & 0x0f) + ")");
      }
      if (expr.op === "inserti128") {
        if ((imm & 1) === 0) {
          return bindBv(s, 256, "(concat ((_ extract 255 128) " + a + ") " + b + ")");
        }
        return bindBv(s, 256, "(concat " + b + " ((_ extract 127 0) " + a + "))");
      }
      return null;
    }
    case "vecBroadcast": {
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      if (aRaw === null) return null;
      const src = bindBv(s, 128, aRaw);
      const width = expr.width;
      if (expr.laneBits === 128) {
        const expr128 =
          width === 512
            ? "(concat (concat " + src + " " + src + ") (concat " + src + " " + src + "))"
            : width === 256
              ? "(concat " + src + " " + src + ")"
              : src;
        return bindBv(s, width, expr128);
      }
      const laneBits = expr.laneBits;
      const lane = "((_ extract " + String(laneBits - 1) + " 0) " + src + ")";
      const lanes = width / laneBits;
      const parts: string[] = [];
      for (let i = 0; i < lanes; i++) parts.push(lane);
      return bindBv(s, width, concatMsbToLsb(parts));
    }
    case "vecExtract128": {
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      if (aRaw === null) return null;
      const a = bindBv(s, 256, aRaw);
      return bindBv(s, 128, "((_ extract " + (expr.high ? "255 128" : "127 0") + ") " + a + ")");
    }
    case "vecBinOp": {
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      const bRaw = lowerVecExpr(s, preFlags, tmps, expr.b);
      if (aRaw === null || bRaw === null) return null;
      const w = expr.width;
      const a = bindBv(s, w, aRaw);
      const bWidth =
        expr.op === "shl_low64" || expr.op === "shr_low64" || expr.op === "sar_low64" ? 128 : w;
      const b = bindBv(s, bWidth, bRaw);
      const lb = expr.laneBits;
      const nLanes = w / lb;
      switch (expr.op) {
        case "and": return bindBv(s, w, "(bvand " + a + " " + b + ")");
        case "andn": return bindBv(s, w, "(bvand (bvnot " + a + ") " + b + ")");
        case "or": return bindBv(s, w, "(bvor " + a + " " + b + ")");
        case "xor": return bindBv(s, w, "(bvxor " + a + " " + b + ")");
        case "shl_low64": return smtVecShiftLanes(s, "shl", w, lb as 16 | 32 | 64, a, extractLane(b, 64, 0));
        case "shr_low64": return smtVecShiftLanes(s, "shr", w, lb as 16 | 32 | 64, a, extractLane(b, 64, 0));
        case "sar_low64": return smtVecShiftLanes(s, "sar", w, lb as 16 | 32 | 64, a, extractLane(b, 64, 0));
        case "add":
        case "sub": {
          const bvOp = expr.op === "add" ? "bvadd" : "bvsub";
          const parts: string[] = [];
          for (let i = nLanes - 1; i >= 0; i--) {
            parts.push("(" + bvOp + " " + extractLane(a, lb, i) + " " + extractLane(b, lb, i) + ")");
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "addus":
        case "subus": {
          const maxU = bvLit(lb === 8 ? 0xff : 0xffff, lb);
          const zeroU = bvLit(0, lb);
          const parts: string[] = [];
          for (let i = nLanes - 1; i >= 0; i--) {
            const al = extractLane(a, lb, i);
            const bl = extractLane(b, lb, i);
            if (expr.op === "addus") {
              const extA = "((_ zero_extend 1) " + al + ")";
              const extB = "((_ zero_extend 1) " + bl + ")";
              const sum = "(bvadd " + extA + " " + extB + ")";
              parts.push("(ite (= ((_ extract " + String(lb) + " " + String(lb) + ") " + sum + ") #b1) " + maxU + " ((_ extract " + String(lb - 1) + " 0) " + sum + "))");
            } else {
              parts.push("(ite (bvult " + al + " " + bl + ") " + zeroU + " (bvsub " + al + " " + bl + "))");
            }
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "adds":
        case "subs": {
          const minS = lb === 8 ? -128 : -32768;
          const maxS = lb === 8 ? 127 : 32767;
          const bvOp = expr.op === "adds" ? "bvadd" : "bvsub";
          const parts: string[] = [];
          for (let i = nLanes - 1; i >= 0; i--) {
            const extA = "((_ sign_extend 1) " + extractLane(a, lb, i) + ")";
            const extB = "((_ sign_extend 1) " + extractLane(b, lb, i) + ")";
            const sum = bindBv(s, lb + 1, "(" + bvOp + " " + extA + " " + extB + ")");
            parts.push(smtClampSigned(sum, lb + 1, lb, minS, maxS));
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "minu":
        case "maxu":
        case "mins":
        case "maxs": {
          const cmpOp = expr.op === "minu" ? "bvult" : expr.op === "maxu" ? "bvugt" : expr.op === "mins" ? "bvslt" : "bvsgt";
          const parts: string[] = [];
          for (let i = nLanes - 1; i >= 0; i--) {
            const al = extractLane(a, lb, i);
            const bl = extractLane(b, lb, i);
            parts.push("(ite (" + cmpOp + " " + al + " " + bl + ") " + al + " " + bl + ")");
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "mullw":
        case "mull": {
          const parts: string[] = [];
          for (let i = nLanes - 1; i >= 0; i--) {
            parts.push("(bvmul " + extractLane(a, lb, i) + " " + extractLane(b, lb, i) + ")");
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "muludq": {
          const n64 = w / 64;
          const parts: string[] = [];
          for (let i = n64 - 1; i >= 0; i--) {
            const al = "((_ zero_extend 32) " + extractLane(a, 32, i * 2) + ")";
            const bl = "((_ zero_extend 32) " + extractLane(b, 32, i * 2) + ")";
            parts.push("(bvmul " + al + " " + bl + ")");
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "sadbw": {
          const n64 = w / 64;
          const parts: string[] = [];
          for (let h = n64 - 1; h >= 0; h--) {
            let sum = bvLit(0, 16);
            for (let i = 0; i < 8; i++) {
              const al = extractLane(a, 8, h * 8 + i);
              const bl = extractLane(b, 8, h * 8 + i);
              const diff = "(ite (bvuge " + al + " " + bl + ") (bvsub " + al + " " + bl + ") (bvsub " + bl + " " + al + "))";
              sum = "(bvadd " + sum + " ((_ zero_extend 8) " + diff + "))";
            }
            parts.push("((_ zero_extend 48) " + bindBv(s, 16, sum) + ")");
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "cmpeq":
        case "cmpgt": {
          const ones =
            lb === 64 ? bv64Hex(0xffffffff, 0xffffffff) : bvLit(lb === 8 ? 0xff : lb === 16 ? 0xffff : 0xffffffff, lb);
          const zero = bvLit(0, lb);
          const parts: string[] = [];
          for (let i = nLanes - 1; i >= 0; i--) {
            const al = extractLane(a, lb, i);
            const bl = extractLane(b, lb, i);
            const cond = expr.op === "cmpeq" ? "(= " + al + " " + bl + ")" : "(bvsgt " + al + " " + bl + ")";
            parts.push("(ite " + cond + " " + ones + " " + zero + ")");
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "pshufb": {
          const chunks = w / 128;
          const parts: string[] = [];
          const zero8 = bvLit(0, 8);
          for (let c = chunks - 1; c >= 0; c--) {
            const base = c * 16;
            const srcBytes: string[] = [];
            for (let j = 0; j < 16; j++) srcBytes.push(extractLane(a, 8, base + j));
            for (let i = 15; i >= 0; i--) {
              const ctrl = bindBv(s, 8, extractLane(b, 8, base + i));
              const sel = "((_ extract 3 0) " + ctrl + ")";
              let lut = srcBytes[15] as string;
              for (let j = 14; j >= 0; j--) {
                lut = "(ite (= " + sel + " #x" + j.toString(16) + ") " + (srcBytes[j] as string) + " " + lut + ")";
              }
              parts.push("(ite (= ((_ extract 7 7) " + ctrl + ") #b1) " + zero8 + " " + lut + ")");
            }
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "permd": {
          const srcDwords: string[] = [];
          for (let j = 0; j < 8; j++) srcDwords.push(extractLane(b, 32, j));
          const parts: string[] = [];
          for (let i = 7; i >= 0; i--) {
            const sel = bindBv(s, 3, "((_ extract 2 0) " + extractLane(a, 32, i) + ")");
            let lut = srcDwords[7] as string;
            for (let j = 6; j >= 0; j--) {
              lut = "(ite (= " + sel + " #b" + j.toString(2).padStart(3, "0") + ") " + (srcDwords[j] as string) + " " + lut + ")";
            }
            parts.push(lut);
          }
          return bindBv(s, 256, concatMsbToLsb(parts));
        }
        case "packusdw": {
          const chunks = w / 128;
          const parts: string[] = [];
          for (let c = chunks - 1; c >= 0; c--) {
            const base = c * 4;
            for (let i = 3; i >= 0; i--) {
              parts.push(smtClampSigned(extractLane(b, 32, base + i), 32, 16, 0, 65535));
            }
            for (let i = 3; i >= 0; i--) {
              parts.push(smtClampSigned(extractLane(a, 32, base + i), 32, 16, 0, 65535));
            }
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "sllv":
        case "shl_var":
        case "srlv":
        case "srav": {
          const bvShiftOp = expr.op === "sllv" || expr.op === "shl_var" ? "bvshl" : expr.op === "srlv" ? "bvlshr" : "bvashr";
          const zeroLane = bvLit(0, lb);
          const allOnes = lb === 64 ? bv64Hex(0xffffffff, 0xffffffff) : bvLit(0xffffffff, lb);
          const lim = bvLit(lb, lb);
          const parts: string[] = [];
          for (let i = nLanes - 1; i >= 0; i--) {
            const al = bindBv(s, lb, extractLane(a, lb, i));
            const cnt = bindBv(s, lb, extractLane(b, lb, i));
            const satVal =
              expr.op === "srav"
                ? "(ite (= ((_ extract " + String(lb - 1) + " " + String(lb - 1) + ") " + al + ") #b1) " + allOnes + " " + zeroLane + ")"
                : zeroLane;
            parts.push("(ite (bvuge " + cnt + " " + lim + ") " + satVal + " (" + bvShiftOp + " " + al + " " + cnt + "))");
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "punpckl":
        case "punpckh": {
          const isHigh = expr.op === "punpckh";
          const chunks = w / 128;
          const lanesPer128 = 128 / lb;
          const half = lanesPer128 / 2;
          const parts: string[] = [];
          for (let c = chunks - 1; c >= 0; c--) {
            const base = c * lanesPer128 + (isHigh ? half : 0);
            for (let i = half - 1; i >= 0; i--) {
              parts.push(extractLane(b, lb, base + i));
              parts.push(extractLane(a, lb, base + i));
            }
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        case "packss":
        case "packus": {
          const isUnsigned = expr.op === "packus";
          const dstBits = lb / 2;
          const minS = isUnsigned ? 0 : dstBits === 8 ? -128 : -32768;
          const maxS = isUnsigned ? 255 : dstBits === 8 ? 127 : 32767;
          const chunks = w / 128;
          const srcLanesPer128 = 128 / lb;
          const parts: string[] = [];
          for (let c = chunks - 1; c >= 0; c--) {
            const base = c * srcLanesPer128;
            for (let i = srcLanesPer128 - 1; i >= 0; i--) {
              parts.push(smtClampSigned(extractLane(b, lb, base + i), lb, dstBits, minS, maxS));
            }
            for (let i = srcLanesPer128 - 1; i >= 0; i--) {
              parts.push(smtClampSigned(extractLane(a, lb, base + i), lb, dstBits, minS, maxS));
            }
          }
          return bindBv(s, w, concatMsbToLsb(parts));
        }
        default:
          return null;
      }
    }
  }
}

function smtMaskToBits64(raw64: string, bits: IrMaskWidth): string {
  if (bits === 64) return raw64;
  return "((_ zero_extend " + String(64 - bits) + ") ((_ extract " + String(bits - 1) + " 0) " + raw64 + "))";
}

function smtCmpImm8Pred(imm: number, al: string, bl: string, signed: boolean): string {
  switch (imm & 7) {
    case 0: return "(= " + al + " " + bl + ")";
    case 1: return (signed ? "(bvslt " : "(bvult ") + al + " " + bl + ")";
    case 2: return (signed ? "(bvsle " : "(bvule ") + al + " " + bl + ")";
    case 3: return "false";
    case 4: return "(not (= " + al + " " + bl + "))";
    case 5: return (signed ? "(bvsge " : "(bvuge ") + al + " " + bl + ")";
    case 6: return (signed ? "(bvsgt " : "(bvugt ") + al + " " + bl + ")";
    default: return "true";
  }
}

function lowerMaskExpr(
  s: SymState,
  preFlags: SymState,
  tmps: Map<number, string>,
  expr: IrMaskExpr,
): string | null {
  switch (expr.kind) {
    case "maskReg": {
      if (s.kregs === null) return null;
      return s.kregs[expr.reg & 7] as string;
    }
    case "maskLoad": {
      const addr = calcIrAddr(s, expr.addr);
      if (addr === null) return null;
      const boundAddr = bindBv(s, 64, addr);
      s.memAccesses.push({
        addr: boundAddr,
        width: expr.bytes,
        requiredAlign: 1,
        write: false,
        declCount: s.decls.length,
        defCount: s.defs.length,
        pathSnapshot: s.path.slice(),
      });
      const raw = loadMemBytesLe(s.mem, boundAddr, expr.bytes);
      const rawBits = expr.bytes * 8;
      return rawBits === 64 ? bindBv(s, 64, raw) : bindBv(s, 64, "((_ zero_extend " + String(64 - rawBits) + ") " + raw + ")");
    }
    case "maskFromGpr": {
      const v = lowerIrExpr(s, preFlags, tmps, expr.expr);
      if (v === null) return null;
      const w = irExprWidth(expr.expr);
      const v64 = w === 64 ? v : "((_ zero_extend " + String(64 - w) + ") " + v + ")";
      return bindBv(s, 64, smtMaskToBits64(v64, expr.bits));
    }
    case "maskBinOp": {
      const a = lowerMaskExpr(s, preFlags, tmps, expr.a);
      const b = lowerMaskExpr(s, preFlags, tmps, expr.b);
      if (a === null || b === null) return null;
      let res64: string;
      if (expr.op === "or") res64 = "(bvor " + a + " " + b + ")";
      else if (expr.op === "and") res64 = "(bvand " + a + " " + b + ")";
      else if (expr.op === "andn") res64 = "(bvand (bvnot " + a + ") " + b + ")";
      else if (expr.op === "xor") res64 = "(bvxor " + a + " " + b + ")";
      else res64 = "(bvnot (bvxor " + a + " " + b + "))";
      return bindBv(s, 64, smtMaskToBits64(res64, expr.bits));
    }
    case "maskNot": {
      const a = lowerMaskExpr(s, preFlags, tmps, expr.a);
      if (a === null) return null;
      return bindBv(s, 64, smtMaskToBits64("(bvnot " + a + ")", expr.bits));
    }
    case "maskShift": {
      const a = lowerMaskExpr(s, preFlags, tmps, expr.a);
      if (a === null) return null;
      const sh = expr.imm & 0xff;
      if (sh === 0) return bindBv(s, 64, smtMaskToBits64(a, expr.bits));
      if (sh >= expr.bits) return bv64Int(0);
      const narrow = expr.bits === 64 ? a : "((_ extract " + String(expr.bits - 1) + " 0) " + a + ")";
      const shifted = (expr.dir === "shl" ? "(bvshl " : "(bvlshr ") + narrow + " " + bvLit(sh, expr.bits) + ")";
      return expr.bits === 64
        ? bindBv(s, 64, shifted)
        : bindBv(s, 64, "((_ zero_extend " + String(64 - expr.bits) + ") " + shifted + ")");
    }
    case "maskFromVecCmp": {
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      const bRaw = lowerVecExpr(s, preFlags, tmps, expr.b);
      if (aRaw === null || bRaw === null) return null;
      const a = bindBv(s, expr.width, aRaw);
      const b = bindBv(s, expr.width, bRaw);
      const hasMask = expr.maskReg !== undefined && expr.maskReg >= 1 && expr.maskReg <= 7;
      const kTerm = hasMask ? (s.kregs !== null ? (s.kregs[expr.maskReg as number] as string) : null) : null;
      if (hasMask && kTerm === null) return null;
      const nLanes = expr.width / expr.laneBits;
      const zeroLane = bvLit(0, expr.laneBits);
      const bitsMsb: string[] = [];
      for (let i = nLanes - 1; i >= 0; i--) {
        const al = extractLane(a, expr.laneBits, i);
        const bl = extractLane(b, expr.laneBits, i);
        let pred: string;
        if (expr.op === "eq") pred = "(= " + al + " " + bl + ")";
        else if (expr.op === "gt") pred = "(bvsgt " + al + " " + bl + ")";
        else if (expr.op === "cmpb") pred = smtCmpImm8Pred(expr.imm ?? 0, al, bl, true);
        else if (expr.op === "cmpub") pred = smtCmpImm8Pred(expr.imm ?? 0, al, bl, false);
        else if (expr.op === "testm") pred = "(not (= (bvand " + al + " " + bl + ") " + zeroLane + "))";
        else pred = "(= (bvand " + al + " " + bl + ") " + zeroLane + ")";
        if (kTerm !== null) {
          pred = "(and (= ((_ extract " + String(i) + " " + String(i) + ") " + kTerm + ") #b1) " + pred + ")";
        }
        bitsMsb.push("(ite " + pred + " #b1 #b0)");
      }
      const rawBits = concatMsbToLsb(bitsMsb);
      if (nLanes === 64) return bindBv(s, 64, rawBits);
      return bindBv(s, 64, "((_ zero_extend " + String(64 - nLanes) + ") " + rawBits + ")");
    }
    case "maskFromVecMsb": {
      const aRaw = lowerVecExpr(s, preFlags, tmps, expr.a);
      if (aRaw === null) return null;
      const a = bindBv(s, expr.width, aRaw);
      const nBytes = expr.width / 8;
      const bitsMsb: string[] = [];
      for (let i = nBytes - 1; i >= 0; i--) {
        const b = i * 8 + 7;
        bitsMsb.push("((_ extract " + String(b) + " " + String(b) + ") " + a + ")");
      }
      const rawBits = concatMsbToLsb(bitsMsb);
      if (nBytes === 64) return bindBv(s, 64, rawBits);
      return bindBv(s, 64, "((_ zero_extend " + String(64 - nBytes) + ") " + rawBits + ")");
    }
  }
}

function smtBzhi(s: SymState, w: 32 | 64, src: string, idx: string): string {
  const cnt8 = "((_ extract 7 0) " + idx + ")";
  const cntW = "((_ zero_extend " + String(w - 8) + ") " + cnt8 + ")";
  const wLit = bvLit(w, w);
  const oneW = bvLit(1, w);
  const mask = "(bvsub (bvshl " + oneW + " " + cntW + ") " + oneW + ")";
  return bindBv(s, w, "(ite (bvuge " + cntW + " " + wLit + ") " + src + " (bvand " + src + " " + mask + "))");
}

function bswapBv(val: string, width: number): string {
  const bytes = width / 8;
  let out = "((_ extract 7 0) " + val + ")";
  for (let i = 1; i < bytes; i++) {
    const hi = i * 8 + 7;
    const lo = i * 8;
    out = "(concat " + out + " ((_ extract " + String(hi) + " " + String(lo) + ") " + val + "))";
  }
  return out;
}

function lowerIrExpr(
  s: SymState,
  preFlags: SymState,
  tmps: Map<number, string>,
  expr: IrExpr,
): string | null {
  switch (expr.kind) {
    case "const":
      return u64ToBvLit(expr.value, expr.width);
    case "reg":
      return readIrPlace(s, expr.place);
    case "tmp":
      return tmps.get(expr.id) ?? null;
    case "load": {
      if (expr.width !== 1 && expr.width !== 2 && expr.width !== 4 && expr.width !== 8) return null;
      const addr = calcIrAddr(s, expr.addr);
      if (addr === null) return null;
      const boundAddr = bindBv(s, 64, addr);
      s.memAccesses.push({
        addr: boundAddr,
        width: expr.width,
        requiredAlign: 1,
        write: false,
        declCount: s.decls.length,
        defCount: s.defs.length,
        pathSnapshot: s.path.slice(),
      });
      if (s.roTableLemmas !== null) attachX64RoTableLemmas(s, boundAddr, expr.width);
      return loadMem(s.mem, boundAddr, expr.width);
    }
    case "lea": {
      const addr = calcIrAddr(s, expr.addr);
      if (addr === null) return null;
      return expr.width === 64 ? addr : "((_ extract " + String(expr.width - 1) + " 0) " + addr + ")";
    }
    case "unop": {
      const x = lowerIrExpr(s, preFlags, tmps, expr.x);
      if (x === null) return null;
      if (expr.op === "not") return "(bvnot " + x + ")";
      if (expr.op === "neg") return "(bvneg " + x + ")";
      if (expr.op === "bswap" && (expr.width === 32 || expr.width === 64)) return bswapBv(bindBv(s, expr.width, x), expr.width);
      return null;
    }
    case "binop": {
      const w = expr.width;
      const aRaw = lowerIrExpr(s, preFlags, tmps, expr.a);
      const bRaw = lowerIrExpr(s, preFlags, tmps, expr.b);
      if (aRaw === null || bRaw === null) return null;
      if (expr.op === "add") return bindBv(s, w, "(bvadd " + aRaw + " " + bRaw + ")");
      if (expr.op === "sub") return bindBv(s, w, "(bvsub " + aRaw + " " + bRaw + ")");
      if (expr.op === "adc" || expr.op === "sbb") {
        const cinBv = "(ite " + preFlags.cf + " " + bvLit(1, w) + " " + bvLit(0, w) + ")";
        const bvOp = expr.op === "adc" ? "bvadd" : "bvsub";
        return bindBv(s, w, "(" + bvOp + " (" + bvOp + " " + bindBv(s, w, aRaw) + " " + bindBv(s, w, bRaw) + ") " + cinBv + ")");
      }
      if (expr.op === "and") return bindBv(s, w, "(bvand " + aRaw + " " + bRaw + ")");
      if (expr.op === "or") return bindBv(s, w, "(bvor " + aRaw + " " + bRaw + ")");
      if (expr.op === "xor") return bindBv(s, w, "(bvxor " + aRaw + " " + bRaw + ")");
      if (expr.op === "bts" || expr.op === "btr" || expr.op === "btc") {
        const a = bindBv(s, w, aRaw);
        const bWide = extendCountBv(bRaw, irExprWidth(expr.b), w);
        const bitIdx = bindBv(s, w, "(bvand " + bWide + " " + bvLit(w - 1, w) + ")");
        const bitMask = bindBv(s, w, "(bvshl " + bvLit(1, w) + " " + bitIdx + ")");
        if (expr.op === "bts") return bindBv(s, w, "(bvor " + a + " " + bitMask + ")");
        if (expr.op === "btr") return bindBv(s, w, "(bvand " + a + " (bvnot " + bitMask + "))");
        return bindBv(s, w, "(bvxor " + a + " " + bitMask + ")");
      }
      if (expr.op === "imul") return bindBv(s, w, "(bvmul " + bindBv(s, w, aRaw) + " " + bindBv(s, w, bRaw) + ")");
      if (expr.op === "shl" || expr.op === "shr" || expr.op === "sar") {
        const mask = w === 64 ? 63 : 31;
        const bWide = extendCountBv(bRaw, irExprWidth(expr.b), w);
        const cntRaw = "(bvand " + bWide + " " + bvLit(mask, w) + ")";
        const bvOp = expr.op === "shl" ? "bvshl" : expr.op === "shr" ? "bvlshr" : "bvashr";
        return bindBv(s, w, "(" + bvOp + " " + bindBv(s, w, aRaw) + " " + bindBv(s, w, cntRaw) + ")");
      }
      if (expr.op === "rol" || expr.op === "ror") {
        const a = bindBv(s, w, aRaw);
        const wMask = w - 1;
        if (bRaw.startsWith("#x")) {
          const k = Number.parseInt(bRaw.slice(2), 16) & wMask;
          if (k === 0) return a;
          const rotated =
            expr.op === "rol"
              ? "(concat ((_ extract " + String(w - 1 - k) + " 0) " + a + ") ((_ extract " + String(w - 1) + " " + String(w - k) + ") " + a + "))"
              : "(concat ((_ extract " + String(k - 1) + " 0) " + a + ") ((_ extract " + String(w - 1) + " " + String(k) + ") " + a + "))";
          return bindBv(s, w, rotated);
        }
        const bWide = extendCountBv(bRaw, irExprWidth(expr.b), w);
        const cnt = bindBv(s, w, "(bvand " + bWide + " " + bvLit(wMask, w) + ")");
        const inv = "(bvsub " + bvLit(w, w) + " " + cnt + ")";
        const rotated =
          expr.op === "rol"
            ? "(bvor (bvshl " + a + " " + cnt + ") (bvlshr " + a + " " + inv + "))"
            : "(bvor (bvlshr " + a + " " + cnt + ") (bvshl " + a + " " + inv + "))";
        return bindBv(s, w, "(ite (= " + cnt + " " + bvLit(0, w) + ") " + a + " " + rotated + ")");
      }
      return null;
    }
    case "zext": {
      const x = lowerIrExpr(s, preFlags, tmps, expr.x);
      if (x === null || expr.toWidth <= expr.fromWidth) return null;
      return "((_ zero_extend " + String(expr.toWidth - expr.fromWidth) + ") " + x + ")";
    }
    case "sext": {
      const x = lowerIrExpr(s, preFlags, tmps, expr.x);
      if (x === null || expr.toWidth <= expr.fromWidth) return null;
      return "((_ sign_extend " + String(expr.toWidth - expr.fromWidth) + ") " + x + ")";
    }
    case "cond": {
      const c = evalCond(preFlags, expr.cc);
      if (c === null) return null;
      return "(ite " + c + " #x01 #x00)";
    }
    case "select": {
      const c = evalCond(preFlags, expr.cc);
      const tv = lowerIrExpr(s, preFlags, tmps, expr.ifTrue);
      const fv = lowerIrExpr(s, preFlags, tmps, expr.ifFalse);
      if (c === null || tv === null || fv === null) return null;
      return "(ite " + c + " " + tv + " " + fv + ")";
    }
    case "vecToGpr": {
      const v = lowerVecExpr(s, preFlags, tmps, expr.vec);
      if (v === null) return null;
      return "((_ extract " + String(expr.bits - 1) + " 0) " + v + ")";
    }
    case "vecMovemask": {
      const vRaw = lowerVecExpr(s, preFlags, tmps, expr.vec);
      if (vRaw === null) return null;
      const v = bindBv(s, expr.width, vRaw);
      const nBytes = expr.width / 8;
      const bitsMsb: string[] = [];
      for (let i = nBytes - 1; i >= 0; i--) {
        const b = i * 8 + 7;
        bitsMsb.push("((_ extract " + String(b) + " " + String(b) + ") " + v + ")");
      }
      const maskRaw = concatMsbToLsb(bitsMsb);
      if (nBytes === 32) return bindBv(s, 32, maskRaw);
      return bindBv(s, 32, "((_ zero_extend " + String(32 - nBytes) + ") " + maskRaw + ")");
    }
    case "bitscan": {
      const xRaw = lowerIrExpr(s, preFlags, tmps, expr.x);
      if (xRaw === null) return null;
      const x = bindBv(s, expr.width, xRaw);
      return bindBv(s, expr.width, smtBitscanIndex(expr.dir, expr.width, x));
    }
    case "bmiUnary": {
      const xRaw = lowerIrExpr(s, preFlags, tmps, expr.x);
      if (xRaw === null) return null;
      const x = bindBv(s, expr.width, xRaw);
      const one = bvLit(1, expr.width);
      if (expr.op === "blsr") return bindBv(s, expr.width, "(bvand " + x + " (bvsub " + x + " " + one + "))");
      if (expr.op === "blsmsk") return bindBv(s, expr.width, "(bvxor " + x + " (bvsub " + x + " " + one + "))");
      return bindBv(s, expr.width, "(bvand " + x + " (bvneg " + x + "))");
    }
    case "maskToGpr": {
      const m = lowerMaskExpr(s, preFlags, tmps, expr.mask);
      if (m === null) return null;
      const masked64 = smtMaskToBits64(m, expr.bits);
      if (expr.gprWidth === 64) return bindBv(s, 64, masked64);
      return bindBv(s, 32, "((_ extract 31 0) " + masked64 + ")");
    }
    case "bzhi": {
      const srcRaw = lowerIrExpr(s, preFlags, tmps, expr.src);
      const idxRaw = lowerIrExpr(s, preFlags, tmps, expr.index);
      if (srcRaw === null || idxRaw === null) return null;
      const src = bindBv(s, expr.width, srcRaw);
      const idx = bindBv(s, expr.width, idxRaw);
      return smtBzhi(s, expr.width, src, idx);
    }
    case "popcnt": {
      const xRaw = lowerIrExpr(s, preFlags, tmps, expr.x);
      if (xRaw === null) return null;
      const x = bindBv(s, expr.width, xRaw);
      const w = expr.width;
      const ext = String(w - 1);
      // Balanced binary adder tree for compact QF_BV popcount
      let terms: string[] = [];
      for (let i = 0; i < w; i++) {
        terms.push("((_ zero_extend " + ext + ") ((_ extract " + String(i) + " " + String(i) + ") " + x + "))");
      }
      while (terms.length > 1) {
        const next: string[] = [];
        for (let i = 0; i < terms.length; i += 2) {
          if (i + 1 < terms.length) {
            next.push(bindBv(s, w, "(bvadd " + (terms[i] as string) + " " + (terms[i + 1] as string) + ")"));
          } else {
            next.push(terms[i] as string);
          }
        }
        terms = next;
      }
      return terms[0] as string;
    }
    case "crc32": {
      const accRaw = lowerIrExpr(s, preFlags, tmps, expr.acc);
      const srcRaw = lowerIrExpr(s, preFlags, tmps, expr.src);
      if (accRaw === null || srcRaw === null) return null;
      const accFull = bindBv(s, expr.width, accRaw);
      let crc = expr.width === 64 ? bindBv(s, 32, "((_ extract 31 0) " + accFull + ")") : accFull;
      const src = bindBv(s, expr.srcWidth, srcRaw);
      // Exact IEEE CRC-32C (Castagnoli, reflected polynomial 0x82f63b78), LSB-first over srcWidth bits.
      for (let i = 0; i < expr.srcWidth; i++) {
        const sBit = "((_ extract " + String(i) + " " + String(i) + ") " + src + ")";
        const cBit = "((_ extract 0 0) " + crc + ")";
        const shifted = "(bvlshr " + crc + " #x00000001)";
        const feedback = "(ite (= (bvxor " + cBit + " " + sBit + ") #b1) #x82f63b78 #x00000000)";
        crc = bindBv(s, 32, "(bvxor " + shifted + " " + feedback + ")");
      }
      return expr.width === 64 ? "((_ zero_extend 32) " + crc + ")" : crc;
    }
  }
}

function applyIrFlagSpec(
  s: SymState,
  preFlags: SymState,
  tmps: Map<number, string>,
  spec: IrFlagSpec,
): boolean {
  switch (spec.kind) {
    case "none":
      return true;
    case "setFlag":
      if (spec.flag === "cf") {
        s.cf = spec.value ? "true" : "false";
        return true;
      }
      return false;
    case "carryAlu": {
      const aRaw = lowerIrExpr(s, preFlags, tmps, spec.lhs);
      const bRaw = lowerIrExpr(s, preFlags, tmps, spec.rhs);
      const rRaw = lowerIrExpr(s, preFlags, tmps, spec.result);
      if (aRaw === null || bRaw === null || rRaw === null) return false;
      const w = spec.width;
      const a = bindBv(s, w, aRaw);
      const b = bindBv(s, w, bRaw);
      const r = bindBv(s, w, rRaw);
      const cinExt = "(ite " + preFlags.cf + " " + bvLit(1, w + 1) + " " + bvLit(0, w + 1) + ")";
      const aExt = "((_ zero_extend 1) " + a + ")";
      const bExt = "((_ zero_extend 1) " + b + ")";
      const sa = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + a + ")";
      const sb = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + b + ")";
      const sr = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";
      if (spec.op === "adc") {
        const sumExt = "(bvadd (bvadd " + aExt + " " + bExt + ") " + cinExt + ")";
        s.cf = bindBool(s, "(= ((_ extract " + String(w) + " " + String(w) + ") " + sumExt + ") #b1)");
        s.of = bindBool(s, "(and (= " + sa + " " + sb + ") (not (= " + sr + " " + sa + ")))");
      } else {
        const subRhs = "(bvadd " + bExt + " " + cinExt + ")";
        s.cf = bindBool(s, "(bvult " + aExt + " " + subRhs + ")");
        s.of = bindBool(s, "(and (not (= " + sa + " " + sb + ")) (not (= " + sr + " " + sa + ")))");
      }
      s.zf = bindBool(s, "(= " + r + " " + bvLit(0, w) + ")");
      s.sf = bindBool(s, "(= " + sr + " #b1)");
      return true;
    }
    case "bittest": {
      const srcRaw = lowerIrExpr(s, preFlags, tmps, spec.src);
      const bitRaw = lowerIrExpr(s, preFlags, tmps, spec.bit);
      if (srcRaw === null || bitRaw === null) return false;
      const w = spec.width;
      const src = bindBv(s, w, srcRaw);
      const bWide = extendCountBv(bitRaw, irExprWidth(spec.bit), w);
      const bitIdx = bindBv(s, w, "(bvand " + bWide + " " + bvLit(w - 1, w) + ")");
      s.cf = bindBool(s, "(= ((_ extract 0 0) (bvlshr " + src + " " + bitIdx + ")) #b1)");
      // Intel SDM BT/BTS/BTR/BTC: ZF is unaffected; OF, SF, AF, PF are undefined.
      s.of = freshUndefBool(s);
      s.sf = freshUndefBool(s);
      return true;
    }
    case "cmp": {
      const a = lowerIrExpr(s, preFlags, tmps, spec.lhs);
      const b = lowerIrExpr(s, preFlags, tmps, spec.rhs);
      if (a === null || b === null) return false;
      setFlagsSub(s, a, b, "(bvsub " + a + " " + b + ")", spec.width);
      return true;
    }
    case "test": {
      const a = lowerIrExpr(s, preFlags, tmps, spec.lhs);
      const b = lowerIrExpr(s, preFlags, tmps, spec.rhs);
      if (a === null || b === null) return false;
      setFlagsLogic(s, "(bvand " + a + " " + b + ")", spec.width);
      return true;
    }
    case "bitscan": {
      const src = lowerIrExpr(s, preFlags, tmps, spec.src);
      if (src === null) return false;
      const zero = bvLit(0, spec.width);
      if (spec.op === "tzcnt" || spec.op === "lzcnt") {
        const cnt = bindBv(s, spec.width, smtBitscanIndex(spec.op, spec.width, src));
        s.cf = bindBool(s, "(= " + src + " " + zero + ")");
        s.zf = bindBool(s, "(= " + cnt + " " + zero + ")");
        s.sf = freshUndefBool(s);
        s.of = freshUndefBool(s);
        return true;
      }
      s.zf = bindBool(s, "(= " + src + " " + zero + ")");
      s.cf = freshUndefBool(s);
      s.sf = freshUndefBool(s);
      s.of = freshUndefBool(s);
      return true;
    }
    case "bmiUnary": {
      const src = lowerIrExpr(s, preFlags, tmps, spec.src);
      const res = lowerIrExpr(s, preFlags, tmps, spec.result);
      if (src === null || res === null) return false;
      const zero = bvLit(0, spec.width);
      const msb = String(spec.width - 1);
      s.zf = spec.op === "blsmsk" ? "false" : bindBool(s, "(= " + res + " " + zero + ")");
      s.sf = bindBool(s, "(= ((_ extract " + msb + " " + msb + ") " + res + ") #b1)");
      s.cf = spec.op === "blsi" ? bindBool(s, "(not (= " + src + " " + zero + "))") : bindBool(s, "(= " + src + " " + zero + ")");
      s.of = "false";
      return true;
    }
    case "andn": {
      const res = lowerIrExpr(s, preFlags, tmps, spec.result);
      if (res === null) return false;
      const zero = bvLit(0, spec.width);
      const msb = String(spec.width - 1);
      s.zf = bindBool(s, "(= " + res + " " + zero + ")");
      s.sf = bindBool(s, "(= ((_ extract " + msb + " " + msb + ") " + res + ") #b1)");
      s.cf = "false";
      s.of = "false";
      return true;
    }
    case "vptest": {
      const aRaw = lowerVecExpr(s, preFlags, tmps, spec.a);
      const bRaw = lowerVecExpr(s, preFlags, tmps, spec.b);
      if (aRaw === null || bRaw === null) return false;
      const a = bindBv(s, spec.width, aRaw);
      const b = bindBv(s, spec.width, bRaw);
      const zero = "(_ bv0 " + String(spec.width) + ")";
      s.zf = bindBool(s, "(= (bvand " + a + " " + b + ") " + zero + ")");
      s.cf = bindBool(s, "(= (bvand (bvnot " + a + ") " + b + ") " + zero + ")");
      s.sf = "false";
      s.of = "false";
      return true;
    }
    case "kortest": {
      const a = lowerMaskExpr(s, preFlags, tmps, spec.a);
      const b = lowerMaskExpr(s, preFlags, tmps, spec.b);
      if (a === null || b === null) return false;
      const orVal = bindBv(s, spec.bits, spec.bits === 64 ? "(bvor " + a + " " + b + ")" : "((_ extract " + String(spec.bits - 1) + " 0) (bvor " + a + " " + b + "))");
      const allOnes =
        spec.bits === 64
          ? bv64Hex(0xffffffff, 0xffffffff)
          : bvLit(spec.bits === 8 ? 0xff : spec.bits === 16 ? 0xffff : 0xffffffff, spec.bits);
      s.zf = bindBool(s, "(= " + orVal + " " + bvZeroN(spec.bits) + ")");
      s.cf = bindBool(s, "(= " + orVal + " " + allOnes + ")");
      s.of = "false";
      s.sf = "false";
      return true;
    }
    case "bzhi": {
      const idx = lowerIrExpr(s, preFlags, tmps, spec.index);
      const res = lowerIrExpr(s, preFlags, tmps, spec.result);
      if (idx === null || res === null) return false;
      const cnt8 = "((_ extract 7 0) " + idx + ")";
      const cntW = "((_ zero_extend " + String(spec.width - 8) + ") " + cnt8 + ")";
      s.cf = bindBool(s, "(bvuge " + cntW + " " + bvLit(spec.width, spec.width) + ")");
      s.zf = bindBool(s, "(= " + res + " " + bvLit(0, spec.width) + ")");
      s.sf = bindBool(s, "(= ((_ extract " + String(spec.width - 1) + " " + String(spec.width - 1) + ") " + res + ") #b1)");
      s.of = "false";
      return true;
    }
    case "popcnt": {
      const src = lowerIrExpr(s, preFlags, tmps, spec.src);
      if (src === null) return false;
      s.zf = bindBool(s, "(= " + src + " " + bvLit(0, spec.width) + ")");
      s.cf = "false";
      s.sf = "false";
      s.of = "false";
      return true;
    }
    case "imul": {
      const a = lowerIrExpr(s, preFlags, tmps, spec.lhs);
      const b = lowerIrExpr(s, preFlags, tmps, spec.rhs);
      const r = lowerIrExpr(s, preFlags, tmps, spec.result);
      if (a === null || b === null || r === null) return false;
      const w = spec.width;
      const fullProd =
        "(bvmul ((_ sign_extend " + String(w) + ") " + a + ") ((_ sign_extend " + String(w) + ") " + b + "))";
      const ovf = bindBool(s, "(not (= ((_ sign_extend " + String(w) + ") " + r + ") " + fullProd + "))");
      s.cf = ovf;
      s.of = ovf;
      s.zf = freshUndefBool(s);
      s.sf = freshUndefBool(s);
      return true;
    }
    case "alu": {
      const a = lowerIrExpr(s, preFlags, tmps, spec.lhs);
      const b = lowerIrExpr(s, preFlags, tmps, spec.rhs);
      const r = lowerIrExpr(s, preFlags, tmps, spec.result);
      if (a === null || b === null || r === null) return false;
      const w = spec.width;
      if (spec.op === "add") {
        setFlagsAdd(s, a, b, r, w);
        return true;
      }
      if (spec.op === "sub") {
        setFlagsSub(s, a, b, r, w);
        return true;
      }
      if (spec.op === "and" || spec.op === "or" || spec.op === "xor") {
        setFlagsLogic(s, r, w);
        return true;
      }
      if (spec.op === "neg") {
        // `lift-x64.ts` models NEG as `0 - x` with `spec.lhs = 0` and `spec.rhs = x` (`b`).
        // Intel SDM NEG: CF = (x != 0), OF = (x == MIN_SIGNED), ZF = (r == 0), SF = msb(r).
        // `setFlagsSub(s, zero, b, r, w)` computes exact CF (`0 <u b` <=> `b != 0`), OF (`b == MIN_SIGNED`), ZF, SF.
        const zero = bvLit(0, w);
        setFlagsSub(s, zero, b, r, w);
        return true;
      }
      return false;
    }
    case "incdec": {
      const oldCf = s.cf;
      const before = lowerIrExpr(s, preFlags, tmps, spec.before);
      const result = lowerIrExpr(s, preFlags, tmps, spec.result);
      if (before === null || result === null) return false;
      const one = bvLit(1, spec.width);
      if (spec.op === "inc") setFlagsAdd(s, before, one, result, spec.width);
      else setFlagsSub(s, before, one, result, spec.width);
      s.cf = oldCf;
      return true;
    }
    case "shift": {
      const w = spec.width;
      const aRaw = lowerIrExpr(s, preFlags, tmps, spec.before);
      const cntRaw = lowerIrExpr(s, preFlags, tmps, spec.count);
      const rRaw = lowerIrExpr(s, preFlags, tmps, spec.result);
      if (aRaw === null || cntRaw === null || rRaw === null) return false;
      const a = bindBv(s, w, aRaw);
      const r = bindBv(s, w, rRaw);
      const cntWide = extendCountBv(cntRaw, irExprWidth(spec.count), w);
      const mask = w === 64 ? 63 : 31;
      if (spec.op === "rol" || spec.op === "ror") {
        const cnt = bindBv(s, w, "(bvand " + cntWide + " " + bvLit(mask, w) + ")");
        const isZero = "(= " + cnt + " " + bvLit(0, w) + ")";
        const isOne = "(= " + cnt + " " + bvLit(1, w) + ")";
        const bitCf =
          spec.op === "rol"
            ? "(= ((_ extract 0 0) " + r + ") #b1)"
            : "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ") #b1)";
        const msbR = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";
        const msb2R = "((_ extract " + String(w - 2) + " " + String(w - 2) + ") " + r + ")";
        const of1 =
          spec.op === "rol"
            ? "(not (= (= " + msbR + " #b1) " + bitCf + "))"
            : "(not (= " + msbR + " " + msb2R + "))";
        s.cf = bindBool(s, "(ite " + isZero + " " + preFlags.cf + " " + bitCf + ")");
        const undefOf = freshUndefBool(s);
        s.of = bindBool(s, "(ite " + isZero + " " + preFlags.of + " (ite " + isOne + " " + of1 + " " + undefOf + "))");
        return true;
      }
      const bvOp = spec.op === "shl" ? "bvshl" : spec.op === "shr" ? "bvlshr" : "bvashr";
      const zero = bvLit(0, w);
      const one = bvLit(1, w);
      const msbA = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + a + ")";
      const msbR = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";

      if (spec.count.kind === "const") {
        const k = (spec.count.value.lo >>> 0) & mask;
        if (k === 0) return true;
        s.zf = bindBool(s, "(= " + r + " " + zero + ")");
        s.sf = bindBool(s, "(= " + msbR + " #b1)");
        if (k < w) {
          const km1 = bvLit(k - 1, w);
          const cfExpr =
            spec.op === "shl"
              ? "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") (bvshl " + a + " " + km1 + ")) #b1)"
              : "(= ((_ extract 0 0) (" + bvOp + " " + a + " " + km1 + ")) #b1)";
          s.cf = bindBool(s, cfExpr);
        } else {
          s.cf = freshUndefBool(s);
        }
        if (k === 1) {
          const ofExpr =
            spec.op === "shl"
              ? "(not (= " + msbR + " " + msbA + "))"
              : spec.op === "shr"
                ? "(= " + msbA + " #b1)"
                : "false";
          s.of = bindBool(s, ofExpr);
        } else {
          s.of = freshUndefBool(s);
        }
        return true;
      }

      const cnt = bindBv(s, w, "(bvand " + cntWide + " " + bvLit(mask, w) + ")");
      const isZero = "(= " + cnt + " " + zero + ")";
      const isOne = "(= " + cnt + " " + one + ")";
      const cntM1 = "(bvsub " + cnt + " " + one + ")";
      const definedCf =
        spec.op === "shl"
          ? "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") (bvshl " + a + " " + cntM1 + ")) #b1)"
          : "(= ((_ extract 0 0) (" + bvOp + " " + a + " " + cntM1 + ")) #b1)";
      const definedOf1 =
        spec.op === "shl"
          ? "(not (= " + msbR + " " + msbA + "))"
          : spec.op === "shr"
            ? "(= " + msbA + " #b1)"
            : "false";
      s.zf = bindBool(s, "(ite " + isZero + " " + preFlags.zf + " (= " + r + " " + zero + "))");
      s.sf = bindBool(s, "(ite " + isZero + " " + preFlags.sf + " (= " + msbR + " #b1))");
      if (w === 32 || w === 64) {
        s.cf = bindBool(s, "(ite " + isZero + " " + preFlags.cf + " " + definedCf + ")");
      } else {
        const undefCf = freshUndefBool(s);
        s.cf = bindBool(
          s,
          "(ite " + isZero + " " + preFlags.cf + " (ite (bvult " + cnt + " " + bvLit(w, w) + ") " + definedCf + " " + undefCf + "))",
        );
      }
      const undefOf = freshUndefBool(s);
      s.of = bindBool(s, "(ite " + isZero + " " + preFlags.of + " (ite " + isOne + " " + definedOf1 + " " + undefOf + "))");
      return true;
    }
  }
}

type StepResult = { ok: true; next: SymState[] } | { ok: false; code: string; message: string };

/** Symbolically steps one lifted x86-64 IR instruction (`LiftedInsn`), refusing `havoc` tier fail-closed. */
type PreCallObligation = {
  siteOffset: number;
  target: number;
  isCall: boolean;
  decls: string[];
  defs: string[];
  path: string[];
  goals: string[];
};

type CalleeExecCtx = {
  byTarget: Map<number, CalleeSummaryHint>;
  baseCtx: LowerCtx;
  preCallSink: PreCallObligation[];
};

function retSlotByteAddr(retSlotLo: string, byteIdx: number): string {
  return byteIdx === 0 ? retSlotLo : "(bvadd " + retSlotLo + " " + bv64Int(byteIdx) + ")";
}

function retAddrByte(retAddrSym: string, byteIdx: number): string {
  return "((_ extract " + String(byteIdx * 8 + 7) + " " + String(byteIdx * 8) + ") " + retAddrSym + ")";
}

function parseVecRegIndex(name: string): number {
  const m = name.match(/^(?:xmm|ymm|zmm)(\d+)$/);
  if (m === null) return -1;
  const idx = Number(m[1]);
  return Number.isInteger(idx) && idx >= 0 && idx < 32 ? idx : -1;
}

/**
 * General Hoare callee summary engine for x86-64 (ported from `smt-wasm32.ts:2807-3050`,
 * Hoare 1969 / Boogie): checks callee `requires`, implicit parameter bounds, pointer safety
 * & disjointness, and stack-frame bounds in a dedicated pre-call VC snapshot before any
 * post-call havocs; havocs clobbered registers/flags and modified memory; and assumes callee
 * `ensures` (including `frame_outside`, `mem_unchanged_all`, quantifiers, FP, and folds)
 * guarded by the call's preconditions inside an isolated callee frame.
 */
function isValidX64FpEnv(env: FpEnvAssumption): boolean {
  if (env.register !== "MXCSR") return false;
  const rm = env.rounding_mode;
  if (rm !== "RNE" && rm !== "RTP" && rm !== "RTN" && rm !== "RTZ") return false;
  if (
    typeof env.flush_to_zero !== "boolean" ||
    typeof env.denormals_are_zero !== "boolean" ||
    typeof env.exceptions_masked !== "boolean"
  ) {
    return false;
  }
  return true;
}

function fpEnvsEqual(a: FpEnvAssumption, b: FpEnvAssumption): boolean {
  return (
    a.register === b.register &&
    a.rounding_mode === b.rounding_mode &&
    a.flush_to_zero === b.flush_to_zero &&
    a.denormals_are_zero === b.denormals_are_zero &&
    a.exceptions_masked === b.exceptions_masked
  );
}

function specExprUsesFp(expr: SpecExpr): boolean {
  if (
    expr.op === "fp_bin" ||
    expr.op === "fp_fma" ||
    expr.op === "fp_un" ||
    expr.op === "fp_cmp" ||
    expr.op === "fp_pred" ||
    expr.op === "fp_cast" ||
    expr.op === "vec4f_lane"
  ) {
    return true;
  }
  if (expr.op === "lit") return expr.sort === "f32" || expr.sort === "f64" || expr.sort === "vec4f";
  if (expr.op === "not" || expr.op === "bitnot" || expr.op === "zext" || expr.op === "sext" || expr.op === "trunc") {
    return specExprUsesFp(expr.x);
  }
  if (expr.op === "and" || expr.op === "or") {
    for (let i = 0; i < expr.args.length; i++) {
      if (specExprUsesFp(expr.args[i] as SpecExpr)) return true;
    }
    return false;
  }
  if (expr.op === "ite") {
    return specExprUsesFp(expr.cond) || specExprUsesFp(expr.thenExpr) || specExprUsesFp(expr.elseExpr);
  }
  if (expr.op === "cmp" || expr.op === "bin") {
    return specExprUsesFp(expr.a) || specExprUsesFp(expr.b);
  }
  if (expr.op === "load") return specExprUsesFp(expr.off);
  if (expr.op === "quant") {
    return specExprUsesFp(expr.lo) || specExprUsesFp(expr.hi) || specExprUsesFp(expr.body);
  }
  if (expr.op === "fold_at") return specExprUsesFp(expr.index);
  if (expr.op === "frame_outside") return specExprUsesFp(expr.off) || specExprUsesFp(expr.len);
  if (expr.op === "vec_broadcast_eq") return specExprUsesFp(expr.value);
  return false;
}

function routineSpecUsesFp(sp: RoutineSpec): boolean {
  if (sp.fpEnv !== undefined && sp.fpEnv !== null) return true;
  for (let i = 0; i < sp.params.length; i++) {
    if ((sp.params[i] as SpecParam).kind === "float") return true;
  }
  for (let i = 0; i < sp.returns.length; i++) {
    const s = (sp.returns[i] as SpecResult).sort;
    if (s === "f32" || s === "f64" || s === "vec4f") return true;
  }
  for (let i = 0; i < sp.lets.length; i++) {
    const l = sp.lets[i] as (typeof sp.lets)[number];
    if (l.sort === "f32" || l.sort === "f64" || l.sort === "vec4f" || specExprUsesFp(l.expr)) return true;
  }
  for (let i = 0; i < sp.requires.length; i++) {
    if (specExprUsesFp(sp.requires[i] as SpecExpr)) return true;
  }
  for (let i = 0; i < sp.ensures.length; i++) {
    if (specExprUsesFp(sp.ensures[i] as SpecExpr)) return true;
  }
  return false;
}

function checkX64CalleeFpEnvCompatibility(
  callerSpec: RoutineSpec,
  summary: CalleeSummaryHint,
  activeRm: FpRoundingMode | undefined,
  allowX64Fp: boolean,
): { ok: true } | { ok: false; code: string; message: string } {
  if (callerSpec.fpEnv !== undefined && callerSpec.fpEnv !== null && !isValidX64FpEnv(callerSpec.fpEnv)) {
    return {
      ok: false,
      code: "prove-fp-env-mismatch",
      message: `caller declares unsupported x86-64 FP environment (register=${String(callerSpec.fpEnv.register)}, rounding_mode=${String(callerSpec.fpEnv.rounding_mode)})`,
    };
  }
  const callerFpEnv: FpEnvAssumption = callerSpec.fpEnv ?? DEFAULT_X64_FP_ENV;

  const hoare = summary.hoare;
  if (hoare !== undefined) {
    const cSpec = hoare.spec;
    if (cSpec.fpEnv !== undefined && cSpec.fpEnv !== null && !isValidX64FpEnv(cSpec.fpEnv)) {
      return {
        ok: false,
        code: "prove-fp-env-mismatch",
        message: `callee at ${String(summary.target)} declares unsupported x86-64 FP environment (register=${String(cSpec.fpEnv.register)}, rounding_mode=${String(cSpec.fpEnv.rounding_mode)})`,
      };
    }
    if (hoare.fpEnv !== undefined && hoare.fpEnv !== null && !isValidX64FpEnv(hoare.fpEnv)) {
      return {
        ok: false,
        code: "prove-fp-env-mismatch",
        message: `callee at ${String(summary.target)} summary carries unsupported x86-64 FP environment (register=${String(hoare.fpEnv.register)}, rounding_mode=${String(hoare.fpEnv.rounding_mode)})`,
      };
    }
    if (
      hoare.fpEnv !== undefined &&
      hoare.fpEnv !== null &&
      cSpec.fpEnv !== undefined &&
      cSpec.fpEnv !== null &&
      !fpEnvsEqual(hoare.fpEnv, cSpec.fpEnv)
    ) {
      return {
        ok: false,
        code: "prove-fp-env-mismatch",
        message: `callee at ${String(summary.target)} summary FP environment (${hoare.fpEnv.rounding_mode}) disagrees with callee spec FP environment (${cSpec.fpEnv.rounding_mode})`,
      };
    }
    const calleeSpecUsesFp =
      (hoare.fpEnv !== undefined && hoare.fpEnv !== null) || routineSpecUsesFp(cSpec);
    if ((calleeSpecUsesFp || hoare.fpEnvDependent === true) && !allowX64Fp) {
      return {
        ok: false,
        code: "prove-fp-refused",
        message: `callee at ${String(summary.target)} uses floating-point semantics, which is refused under fpModel='refuse'`,
      };
    }
    if (hoare.fpEnvDependent === false && !calleeSpecUsesFp) {
      return { ok: true };
    }
    // Enforce exact FP-environment match whenever the callee uses FP OR its FP-environment
    // dependence is unattested (`fpEnvDependent === undefined`), failing closed on any mismatch.
    const calleeFpEnv: FpEnvAssumption = hoare.fpEnv ?? cSpec.fpEnv ?? DEFAULT_X64_FP_ENV;
    if (
      calleeFpEnv.flush_to_zero !== false ||
      calleeFpEnv.denormals_are_zero !== false ||
      calleeFpEnv.exceptions_masked !== true
    ) {
      return {
        ok: false,
        code: "prove-fp-env-mismatch",
        message: `callee at ${String(summary.target)} FP environment requires IEEE non-flushing masked-exception MXCSR mode`,
      };
    }
    if (
      !fpEnvsEqual(callerFpEnv, calleeFpEnv) ||
      (activeRm !== undefined && activeRm !== calleeFpEnv.rounding_mode)
    ) {
      return {
        ok: false,
        code: "prove-fp-env-mismatch",
        message: `callee at ${String(summary.target)} FP environment (${calleeFpEnv.rounding_mode}, ftz=${String(calleeFpEnv.flush_to_zero)}, daz=${String(calleeFpEnv.denormals_are_zero)}, masked=${String(calleeFpEnv.exceptions_masked)}) does not match caller FP environment (${activeRm ?? callerFpEnv.rounding_mode}, ftz=${String(callerFpEnv.flush_to_zero)}, daz=${String(callerFpEnv.denormals_are_zero)}, masked=${String(callerFpEnv.exceptions_masked)})`,
      };
    }
    return { ok: true };
  }

  let legacyUsesFp = false;
  for (let i = 0; i < summary.requires.length; i++) {
    if (specExprUsesFp(summary.requires[i] as SpecExpr)) {
      legacyUsesFp = true;
      break;
    }
  }
  if (!legacyUsesFp) {
    for (let i = 0; i < summary.ensures.length; i++) {
      if (specExprUsesFp(summary.ensures[i] as SpecExpr)) {
        legacyUsesFp = true;
        break;
      }
    }
  }
  if (legacyUsesFp) {
    if (!allowX64Fp) {
      return {
        ok: false,
        code: "prove-fp-refused",
        message: `callee at ${String(summary.target)} uses floating-point semantics, which is refused under fpModel='refuse'`,
      };
    }
    if (
      !fpEnvsEqual(callerFpEnv, DEFAULT_X64_FP_ENV) ||
      (activeRm !== undefined && activeRm !== DEFAULT_X64_FP_ENV.rounding_mode)
    ) {
      return {
        ok: false,
        code: "prove-fp-env-mismatch",
        message: `callee at ${String(summary.target)} legacy FP summary lacks explicit FP environment matching caller (${activeRm ?? callerFpEnv.rounding_mode})`,
      };
    }
  }
  return { ok: true };
}

function applyX64HoareCalleeSummary(
  st: SymState,
  summary: CalleeSummaryHint,
  baseCtx: LowerCtx,
  isCall: boolean,
  siteOffset: number,
  preCallSink: PreCallObligation[] | null,
): { ok: true } | { ok: false; code: string; message: string } {
  const hoare = summary.hoare;
  if (hoare === undefined) {
    return { ok: false, code: "prove-lower-error", message: "missing Hoare summary payload" };
  }
  const fpCompat = checkX64CalleeFpEnvCompatibility(baseCtx.spec, summary, st.fpRoundingMode, true);
  if (!fpCompat.ok) return fpCompat;
  const cSpec = hoare.spec;
  const cHints = hoare.hints;
  const cBindings = buildBindings(cSpec, cHints);
  if (!cBindings.ok) return cBindings;

  const curRsp = st.regs.get("rsp") as string;
  const callerPrivBytes = baseCtx.spec.stackBytes + baseCtx.spec.redZoneBytes;
  const callerPrivLo = callerPrivBytes > 0 ? "(bvsub s0_rsp " + bv64Int(callerPrivBytes) + ")" : null;
  const retSlotLo = isCall ? "(bvsub " + curRsp + " " + bv64Int(8) + ")" : null;
  const calleePrivBytes = Math.max(cSpec.stackBytes + cSpec.redZoneBytes, summary.stackBytes ?? 0);
  const calleeRsp = isCall ? (retSlotLo as string) : curRsp;
  const calleePrivLo = calleePrivBytes > 0 ? "(bvsub " + calleeRsp + " " + bv64Int(calleePrivBytes) + ")" : null;

  // Reject any callee stack return binding overlapping the 8-byte x86-64 return-address slot [rsp, rsp + 8).
  for (const [resName, retLoc] of cBindings.retBindings.entries()) {
    const retExt = parseExtendedParamLoc(retLoc);
    if (retExt !== null && (retExt.kind === "stack_u8" || retExt.kind === "stack_u64") && retExt.disp < 8) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: `callee stack return '${resName}' at '${retLoc}' overlaps the 8-byte x86-64 return-address slot [rsp, rsp + 8)`,
      };
    }
  }

  // Model CALL's 8-byte return-address push BEFORE binding callee entry memory and stack parameters,
  // so callee stack reads and entry memory observe post-CALL memory rather than stale pre-CALL bytes.
  const retAddrSym = retSlotLo === null ? null : "ra_" + String(st.nextSym.n);
  let pushMem: string | null = null;
  if (retSlotLo !== null && retAddrSym !== null) {
    st.nextSym.n += 1;
    const raDecl = "(declare-const " + retAddrSym + " (_ BitVec 64))";
    st.decls.push(raDecl);
    chargeChars(st.termBudget, raDecl.length);
    let m = st.mem;
    for (let b = 0; b < 8; b++) {
      m = "(store " + m + " " + retSlotByteAddr(retSlotLo, b) + " " + retAddrByte(retAddrSym, b) + ")";
    }
    pushMem = bindMem(st, m);
  }
  const calleeEntryMem = pushMem ?? st.mem;

  const calleePreRegs = new Map(st.regs);
  calleePreRegs.set("rsp", calleeRsp);
  const calleePreState: SymState = {
    ...st,
    mem: calleeEntryMem,
    regs: calleePreRegs,
    vecs: st.vecs !== null ? new Map(st.vecs) : null,
    kregs: st.kregs !== null ? st.kregs.slice() : null,
  };

  // Resolve callee parameter terms from the post-CALL entry state (GPR, XMM/FP, stack_u8/u64, minusReg).
  const cParamTerms = new Map<string, string>();
  for (let i = 0; i < cSpec.params.length; i++) {
    const p = cSpec.params[i] as SpecParam;
    const regName = cBindings.paramBindings.get(p.name);
    if (regName === undefined) {
      return { ok: false, code: "prove-callee-binding-mismatch", message: `callee param '${p.name}' has no register binding` };
    }
    const extLoc = parseExtendedParamLoc(regName);
    let pTerm: string | null = null;
    if (extLoc !== null) {
      if (extLoc.kind === "stack_u8" || extLoc.kind === "stack_u64") {
        if (extLoc.disp < 8) {
          return {
            ok: false,
            code: "prove-callee-binding-mismatch",
            message: `callee stack param '${p.name}' at '${regName}' overlaps the 8-byte x86-64 return-address slot [rsp, rsp + 8)`,
          };
        }
        const width = extLoc.kind === "stack_u64" ? 8 : 1;
        const addr = "(bvadd " + calleeRsp + " " + bv64Int(extLoc.disp) + ")";
        st.memAccesses.push({
          addr,
          width,
          requiredAlign: 1,
          write: false,
          declCount: st.decls.length,
          defCount: st.defs.length,
          pathSnapshot: st.path.slice(),
        });
        pTerm =
          extLoc.kind === "stack_u8"
            ? "(select " + calleeEntryMem + " " + addr + ")"
            : readStackU64(calleeEntryMem, calleeRsp, extLoc.disp);
      } else if (extLoc.kind === "vec_lane0") {
        const vSym = calleePreState.vecs?.get("xmm" + String(extLoc.vecIdx)) ?? null;
        if (vSym === null) return { ok: false, code: "prove-callee-binding-mismatch", message: `callee vector location '${regName}' unavailable` };
        pTerm = "((_ extract 7 0) " + vSym + ")";
      } else {
        return { ok: false, code: "prove-callee-binding-mismatch", message: `callee extended parameter location '${regName}' is not supported in Hoare summaries` };
      }
    } else {
      const raw = readReg(calleePreState, regName);
      if (raw === null) {
        return { ok: false, code: "prove-callee-binding-mismatch", message: `invalid callee parameter register '${regName}' for '${p.name}'` };
      }
      const minus = cBindings.paramDelta.get(p.name);
      if (minus !== undefined) {
        const mTerm = readReg(calleePreState, minus);
        if (mTerm === null) {
          return { ok: false, code: "prove-callee-binding-mismatch", message: `invalid callee minus_reg '${minus}' for '${p.name}'` };
        }
        pTerm = "(bvsub " + raw + " " + mTerm + ")";
      } else {
        pTerm = raw;
      }
    }
    cParamTerms.set(p.name, pTerm);
  }

  const readCalleeParamU64 = (name: string): string | null => {
    const p = cSpec.params.find((x) => x.name === name);
    const t = cParamTerms.get(name);
    if (p === undefined || t === undefined) return null;
    if (p.kind === "ptr") return t;
    if (p.kind !== "int") return null;
    if (p.sort === "u64") return t;
    const w = p.sort === "u32" ? 32 : 8;
    return "((_ zero_extend " + String(64 - w) + ") " + t + ")";
  };

  const lowerCalleeSpan64 = (span: SpecSpanExpr): { term: string; noOverflow: string[] } | null => {
    if (span.op === "const") {
      if (!Number.isSafeInteger(span.value) || span.value < 0) return null;
      return { term: bv64Int(span.value), noOverflow: [] };
    }
    if (span.op === "param") {
      const t = readCalleeParamU64(span.name);
      return t === null ? null : { term: t, noOverflow: [] };
    }
    const a = lowerCalleeSpan64(span.a);
    const b = lowerCalleeSpan64(span.b);
    if (a === null || b === null) return null;
    const noOverflow = [...a.noOverflow, ...b.noOverflow];
    if (span.op === "add") {
      const term = "(bvadd " + a.term + " " + b.term + ")";
      noOverflow.push("(bvuge " + term + " " + a.term + ")");
      return { term, noOverflow };
    }
    if (span.op === "sub") {
      const term = "(bvsub " + a.term + " " + b.term + ")";
      noOverflow.push("(bvuge " + a.term + " " + b.term + ")");
      return { term, noOverflow };
    }
    const term = "(bvmul " + a.term + " " + b.term + ")";
    noOverflow.push("(= ((_ extract 127 64) (bvmul ((_ zero_extend 64) " + a.term + ") ((_ zero_extend 64) " + b.term + "))) #x0000000000000000)");
    return { term, noOverflow };
  };

  const effectiveCalleeSpec: RoutineSpec = {
    ...cSpec,
    stackBytes: calleePrivBytes,
    redZoneBytes: 0,
  };
  const callSeq = st.nextSym.n;
  st.nextSym.n += 1;
  const cFoldFnNames = new Map<string, string>();
  const cLetTerms = new Map<string, string>();
  const calleeCw = hoare.callerStackWindow ?? null;
  const calleePreCtx: LowerCtx = {
    spec: effectiveCalleeSpec,
    entryState: calleePreState,
    curState: calleePreState,
    paramBindings: cBindings.paramBindings,
    paramTerms: cParamTerms,
    paramDelta: cBindings.paramDelta,
    retBindings: cBindings.retBindings,
    retDelta: cBindings.retDelta,
    retExprs: cBindings.retExprs,
    letTerms: cLetTerms,
    vars: new Map<string, string>(),
    accTerm: null,
    elemTerm: null,
    elem2Term: null,
    accSort: null,
    elemSort: null,
    foldFnNames: cFoldFnNames,
    nextQuantId: baseCtx.nextQuantId,
    termBudget: st.termBudget,
    callerStackWindow: calleeCw,
  };

  const preGoals: string[] = [];

  // Declare callee-scoped fold UFs and axioms against pre-call memory (skip unused folds).
  const cUsedFolds = collectUsedFoldNames(cSpec, null);
  for (let i = 0; i < cSpec.folds.length; i++) {
    const f = cSpec.folds[i] as SpecFold;
    if (!cUsedFolds.has(f.name)) continue;
    if (foldMemKind(f) !== "pre") {
      return { ok: false, code: "prove-lower-error", message: `callee fold '${f.name}' over post-state memory is not supported in Hoare callee summaries` };
    }
    const fnName = "cfold_" + String(callSeq) + "_" + String(i);
    cFoldFnNames.set(f.name, fnName);
    const fnDecl = "(declare-fun " + fnName + " ((_ BitVec 64)) " + smtSortOf(f.sort) + ")";
    st.decls.push(fnDecl);
    chargeChars(st.termBudget, fnDecl.length);
    const cntExpr = foldCountSpecExpr(f);
    const cntLow = lowerExprChecked(cntExpr, calleePreCtx);
    const ptrTerm = cParamTerms.get(f.ptr) ?? null;
    if (cntLow === null || ptrTerm === null) {
      return { ok: false, code: "prove-callee-binding-mismatch", message: `callee fold '${f.name}' missing pointer or count binding` };
    }
    if (cntLow.safe !== "true") preGoals.push(cntLow.safe);
    const cntSort = exprSort(cntExpr, calleePreCtx);
    const cntTerm = cntSort === "u64" ? cntLow.term : "((_ zero_extend " + String(64 - sortWidth(cntSort)) + ") " + cntLow.term + ")";
    const ptr2Term = f.ptr2 !== undefined && f.ptr2 !== null ? (cParamTerms.get(f.ptr2) ?? null) : null;
    if (f.ptr2 !== undefined && f.ptr2 !== null && ptr2Term === null) {
      return { ok: false, code: "prove-callee-binding-mismatch", message: `callee fold '${f.name}' missing secondary pointer '${f.ptr2}' binding` };
    }
    preGoals.push("(bvult " + cntTerm + " #xffffffffffffffff)");
    const initLow = lowerExprChecked(f.init, calleePreCtx);
    if (initLow === null) return { ok: false, code: "prove-lower-error", message: `cannot lower callee fold '${f.name}' init` };
    if (initLow.safe !== "true") preGoals.push(initLow.safe);
    const baseAx = "(= (" + fnName + " " + bv64Int(0) + ") " + initLow.term + ")";
    st.path.push(baseAx);
    chargeChars(st.termBudget, baseAx.length);
    const elemWidth = foldElemWidth(f.elem);
    const stepIdx = "cfn_" + String(callSeq) + "_" + String(i);
    const stepOff = elemWidth === 1 ? stepIdx : "(bvmul " + stepIdx + " " + bv64Int(elemWidth) + ")";
    calleePreCtx.accTerm = "(" + fnName + " " + stepIdx + ")";
    calleePreCtx.elemTerm = loadMem(calleePreState.mem, "(bvadd " + ptrTerm + " " + stepOff + ")", elemWidth);
    calleePreCtx.elem2Term = ptr2Term !== null ? loadMem(calleePreState.mem, "(bvadd " + ptr2Term + " " + stepOff + ")", elemWidth) : null;
    calleePreCtx.idxTerm = stepIdx;
    calleePreCtx.accSort = f.sort;
    calleePreCtx.elemSort = foldElemSort(f.elem);
    calleePreCtx.foldStepIdx = { smtVar: stepIdx, smtSort: "(_ BitVec 64)", guard: "(bvult " + stepIdx + " " + cntTerm + ")" };
    const stepLow = lowerExprChecked(f.step, calleePreCtx);
    calleePreCtx.accTerm = null;
    calleePreCtx.elemTerm = null;
    calleePreCtx.elem2Term = null;
    calleePreCtx.idxTerm = null;
    calleePreCtx.accSort = null;
    calleePreCtx.elemSort = null;
    calleePreCtx.foldStepIdx = null;
    if (stepLow === null) return { ok: false, code: "prove-lower-error", message: `cannot lower callee fold '${f.name}' step` };
    if (stepLow.safe !== "true") {
      preGoals.push("(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + cntTerm + ") " + stepLow.safe + "))");
    }
    const stepAx = "(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + cntTerm + ") (= (" + fnName + " (bvadd " + stepIdx + " " + bv64Int(1) + ")) " + stepLow.term + ")))";
    st.path.push(stepAx);
    chargeChars(st.termBudget, stepAx.length);
  }

  // Lower callee `spec.lets` into fresh SSA constants before checking `requires`.
  for (let i = 0; i < cSpec.lets.length; i++) {
    const l = cSpec.lets[i] as (typeof cSpec.lets)[number];
    const lt = lowerExprChecked(l.expr, calleePreCtx);
    if (lt === null) return { ok: false, code: "prove-lower-error", message: `cannot lower callee let '${l.name}'` };
    if (lt.safe !== "true") preGoals.push(lt.safe);
    const letSym = "clet_" + String(callSeq) + "_" + String(i);
    const lDecl = "(declare-const " + letSym + " " + smtSortOf(l.sort) + ")";
    const lDef = "(= " + letSym + " " + lt.term + ")";
    st.decls.push(lDecl);
    st.defs.push(lDef);
    chargeChars(st.termBudget, lDecl.length + lDef.length);
    cLetTerms.set(l.name, letSym);
  }

  // Lower callee `spec.requires` in pre-call state (before any post-call havocs).
  const reqGuardParts: string[] = [];
  for (let i = 0; i < cSpec.requires.length; i++) {
    const req = lowerExprChecked(cSpec.requires[i] as SpecExpr, calleePreCtx);
    if (req === null) return { ok: false, code: "prove-lower-error", message: `cannot lower callee requires[${String(i)}]` };
    if (req.safe !== "true") {
      preGoals.push(req.safe);
      reqGuardParts.push(req.safe);
    }
    preGoals.push(req.term);
    reqGuardParts.push(req.term);
  }

  // Stack / return-address slot invariants.
  const hasCalleePtrParam = cSpec.params.some((p) => p.kind === "ptr");
  if (!isCall) {
    preGoals.push("(= " + curRsp + " s0_rsp)");
    if (st.mem !== "s0_mem") {
      for (let rb = 0; rb < 8; rb++) {
        const ra = rb === 0 ? "s0_rsp" : "(bvadd s0_rsp " + bv64Int(rb) + ")";
        preGoals.push("(= (select " + st.mem + " " + ra + ") (select s0_mem " + ra + "))");
      }
    }
  } else {
    preGoals.push("(bvuge " + curRsp + " " + bv64Int(8) + ")");
    preGoals.push(
      callerPrivLo !== null
        ? "(and (bvuge " + (retSlotLo as string) + " " + callerPrivLo + ") (bvule " + curRsp + " s0_rsp))"
        : "false",
    );
    st.memAccesses.push({
      addr: retSlotLo as string,
      width: 8,
      requiredAlign: 1,
      write: true,
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathSnapshot: st.path.slice(),
    });
  }
  if (calleePrivBytes > 0 || hasCalleePtrParam) {
    preGoals.push("(bvuge " + calleeRsp + " " + bv64Int(calleePrivBytes + 16) + ")");
    preGoals.push("(bvule " + calleeRsp + " #xffffffffffff0000)");
  }
  if (calleePrivLo !== null) {
    preGoals.push(
      callerPrivLo !== null
        ? "(and (bvuge " + calleePrivLo + " " + callerPrivLo + ") (bvule " + calleeRsp + " s0_rsp))"
        : "false",
    );
    st.memAccesses.push({
      addr: calleePrivLo,
      width: calleePrivBytes,
      requiredAlign: 1,
      write: false,
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathSnapshot: st.path.slice(),
    });
    st.memAccesses.push({
      addr: calleePrivLo,
      width: calleePrivBytes,
      requiredAlign: 1,
      write: true,
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathSnapshot: st.path.slice(),
    });
  }
  const calleeCwHiOff =
    calleeCw !== null && calleeCw.windowBytes > 0 ? calleeCw.forbiddenPrefixBytes + calleeCw.windowBytes : 0;
  if (calleeCw !== null && calleeCw.windowBytes > 0) {
    const cwLo =
      calleeCw.forbiddenPrefixBytes === 0
        ? calleeRsp
        : "(bvadd " + calleeRsp + " " + bv64Int(calleeCw.forbiddenPrefixBytes) + ")";
    const cwHi = "(bvadd " + calleeRsp + " " + bv64Int(calleeCwHiOff) + ")";
    preGoals.push("(bvuge " + cwLo + " " + calleeRsp + ")");
    preGoals.push("(bvuge " + cwHi + " " + cwLo + ")");
    st.memAccesses.push({
      addr: cwLo,
      width: calleeCw.windowBytes,
      requiredAlign: 1,
      write: false,
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathSnapshot: st.path.slice(),
    });
    if (calleeCw.writable) {
      st.memAccesses.push({
        addr: cwLo,
        width: calleeCw.windowBytes,
        requiredAlign: 1,
        write: true,
        declCount: st.decls.length,
        defCount: st.defs.length,
        pathSnapshot: st.path.slice(),
      });
    }
  }
  // Check every callee parameter's implicit preconditions (int bounds, float finite_only, ptr span/non-null/stack-sep/memAccess).
  const calleeStackLo = calleePrivLo ?? calleeRsp;
  const calleeRetHi = isCall ? curRsp : "(bvadd " + curRsp + " " + bv64Int(8) + ")";
  const calleeDisjointHi =
    calleeCwHiOff > 8 ? "(bvadd " + calleeRsp + " " + bv64Int(calleeCwHiOff) + ")" : calleeRetHi;
  const x64PtrIntervals = new Map<string, { base: string; span: string; end: string }>();
  for (let i = 0; i < cSpec.params.length; i++) {
    const p = cSpec.params[i] as SpecParam;
    const pTerm = cParamTerms.get(p.name) as string;
    if (p.kind === "int") {
      if (p.min !== null) {
        const g = "(bvuge " + pTerm + " " + u65ToSmt(p.min, p.sort) + ")";
        preGoals.push(g);
        reqGuardParts.push(g);
      }
      if (p.max !== null) {
        const g = "(bvule " + pTerm + " " + u65ToSmt(p.max, p.sort) + ")";
        preGoals.push(g);
        reqGuardParts.push(g);
      }
    } else if (p.kind === "float") {
      if (p.finiteOnly === true) {
        if (p.sort === "vec4f") {
          for (let lane = 0; lane < 4; lane++) {
            const fp = "((_ to_fp 8 24) ((_ extract " + String(lane * 32 + 31) + " " + String(lane * 32) + ") " + pTerm + "))";
            const g = "(and (not (fp.isNaN " + fp + ")) (not (fp.isInfinite " + fp + ")))";
            preGoals.push(g);
            reqGuardParts.push(g);
          }
        } else {
          const eb = p.sort === "f32" ? "8 24" : "11 53";
          const fp = "((_ to_fp " + eb + ") " + pTerm + ")";
          const g = "(and (not (fp.isNaN " + fp + ")) (not (fp.isInfinite " + fp + ")))";
          preGoals.push(g);
          reqGuardParts.push(g);
        }
      }
    } else {
      let spanTerm: string | null = null;
      if (p.spanExpr !== null) {
        const spRes = lowerCalleeSpan64(p.spanExpr);
        if (spRes === null) {
          return { ok: false, code: "prove-callee-binding-mismatch", message: `callee pointer '${p.name}' spanExpr cannot be lowered` };
        }
        for (let k = 0; k < spRes.noOverflow.length; k++) {
          preGoals.push(spRes.noOverflow[k] as string);
          reqGuardParts.push(spRes.noOverflow[k] as string);
        }
        spanTerm = spRes.term;
      } else if (p.spanParam !== null) {
        spanTerm = readCalleeParamU64(p.spanParam);
      } else if (p.fixedSpan !== null) {
        spanTerm = bv64Int(p.fixedSpan);
      }
      if (spanTerm === null) {
        return { ok: false, code: "prove-callee-binding-mismatch", message: `callee pointer '${p.name}' has no bounded span` };
      }
      if (!p.nullable) {
        const nn = "(not (= " + pTerm + " " + bv64Int(0) + "))";
        preGoals.push(nn);
        reqGuardParts.push(nn);
      }
      const reqAlign = p.align !== undefined && p.align > 1 ? p.align : 1;
      if (reqAlign > 1) {
        const alignPred = "(= (bvand " + pTerm + " " + bv64Int(reqAlign - 1) + ") " + bv64Int(0) + ")";
        const alignGoal = p.nullable ? "(or (= " + pTerm + " " + bv64Int(0) + ") " + alignPred + ")" : alignPred;
        preGoals.push(alignGoal);
        reqGuardParts.push(alignGoal);
      }
      const endExpr = "(bvadd " + pTerm + " " + spanTerm + ")";
      const noWrap = "(bvuge " + endExpr + " " + pTerm + ")";
      const sepStk = "(or (bvule " + endExpr + " " + calleeStackLo + ") (bvuge " + pTerm + " " + calleeDisjointHi + ") (= " + spanTerm + " " + bv64Int(0) + "))";
      preGoals.push(noWrap);
      preGoals.push(sepStk);
      reqGuardParts.push(noWrap);
      reqGuardParts.push(sepStk);
      x64PtrIntervals.set(p.name, { base: pTerm, span: spanTerm, end: endExpr });
      if (p.access === "read" || p.access === "readwrite") {
        st.memAccesses.push({
          addr: pTerm,
          width: 0,
          widthExpr: spanTerm,
          requiredAlign: reqAlign,
          write: false,
          declCount: st.decls.length,
          defCount: st.defs.length,
          pathSnapshot: st.path.slice(),
        });
      }
      if (p.access === "write" || p.access === "readwrite") {
        st.memAccesses.push({
          addr: pTerm,
          width: 0,
          widthExpr: spanTerm,
          requiredAlign: reqAlign,
          write: true,
          declCount: st.decls.length,
          defCount: st.defs.length,
          pathSnapshot: st.path.slice(),
        });
      }
    }
  }
  for (let i = 0; i < cSpec.disjointPairs.length; i++) {
    const pair = cSpec.disjointPairs[i] as [string, string];
    const a = x64PtrIntervals.get(pair[0]);
    const b = x64PtrIntervals.get(pair[1]);
    if (a === undefined || b === undefined) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: `callee memory.disjoint_pairs references unbound pointer '${pair[0]}' or '${pair[1]}'`,
      };
    }
    const disj =
      "(or (= " + a.span + " " + bv64Int(0) + ") (= " + b.span + " " + bv64Int(0) + ") (bvule " + a.end + " " + b.base + ") (bvule " + b.end + " " + a.base + "))";
    preGoals.push(disj);
    reqGuardParts.push(disj);
  }

  // Record pre-call VC snapshot STRICTLY BEFORE any post-call havocs or assumed postconditions.
  if (preCallSink !== null) {
    if (preGoals.length > 0) {
      preCallSink.push({
        siteOffset,
        target: summary.target,
        isCall,
        decls: st.decls.slice(),
        defs: st.defs.slice(),
        path: st.path.slice(),
        goals: preGoals,
      });
    }
  } else {
    for (let i = 0; i < preGoals.length; i++) st.safetyObligations.push(preGoals[i] as string);
  }

  const calleeEntryState: SymState = calleePreState;

  // Havoc clobbered registers, vector/FP registers, opmasks, and flags.
  const provesMemUnchangedAll = cSpec.ensures.some((e) => e.op === "mem_unchanged_all");
  const hasWritableCalleeCw = calleeCw !== null && calleeCw.writable && calleeCw.windowBytes > 0;
  const needMemHavoc = !provesMemUnchangedAll || calleePrivBytes > 0 || hasWritableCalleeCw;
  for (let i = 0; i < summary.clobbers.length; i++) {
    const cl = summary.clobbers[i] as string;
    if (cl === "mem" || cl === "flags" || cl === "rflags" || cl === "eflags") {
      continue;
    } else if (/^k[0-7]$/.test(cl)) {
      if (st.kregs !== null) {
        const ki = Number(cl.slice(1));
        if (ki >= 0 && ki < 8) st.kregs[ki] = freshUndefBv(st, 64);
      }
    } else {
      const vecIdx = parseVecRegIndex(cl);
      if (vecIdx >= 0) {
        if (st.vecs !== null && st.vecBits > 0) {
          const vn = "xmm" + String(vecIdx);
          if (st.vecs.has(vn)) st.vecs.set(vn, freshUndefBv(st, st.vecBits));
        }
      } else {
        const info = lookupSubReg(cl);
        if (info !== null) {
          if (info.base !== "rsp") st.regs.set(info.base, freshUndefBv(st, 64));
        } else {
          return {
            ok: false,
            code: "prove-unmodeled-clobber",
            message: `callee summary clobber '${cl}' is not modeled by the prover`,
          };
        }
      }
    }
  }
  st.cf = freshUndefBool(st);
  st.zf = freshUndefBool(st);
  st.sf = freshUndefBool(st);
  st.of = freshUndefBool(st);

  if (needMemHavoc) {
    const postMemSym = "um_" + String(st.nextSym.n);
    st.nextSym.n += 1;
    const mDecl = "(declare-const " + postMemSym + " (Array (_ BitVec 64) (_ BitVec 8)))";
    st.decls.push(mDecl);
    chargeChars(st.termBudget, mDecl.length);
    st.mem = postMemSym;
    if (retSlotLo !== null && retAddrSym !== null) {
      for (let b = 0; b < 8; b++) {
        const eq = "(= (select " + st.mem + " " + retSlotByteAddr(retSlotLo, b) + ") " + retAddrByte(retAddrSym, b) + ")";
        st.path.push(eq);
        chargeChars(st.termBudget, eq.length);
      }
    }
  } else {
    st.mem = calleeEntryMem;
  }

  // Assume callee `ensures` guarded by call preconditions in an isolated post-call callee frame.
  const calleePostRegs = new Map(st.regs);
  calleePostRegs.set("rsp", calleeRsp);
  const calleePostState: SymState = {
    ...st,
    regs: calleePostRegs,
  };
  const calleePostCtx: LowerCtx = {
    ...calleePreCtx,
    entryState: calleeEntryState,
    curState: calleePostState,
    vars: new Map<string, string>(),
  };
  const reqGuard =
    reqGuardParts.length === 0
      ? null
      : reqGuardParts.length === 1
        ? (reqGuardParts[0] as string)
        : "(and " + reqGuardParts.join(" ") + ")";
  const guardEnsTerm = (reqG: string | null, term: string): string => {
    if (reqG === null) return term;
    // Keep top-level `(forall ((v S)) (=> G B))` at top level as `(forall ((v S)) (=> (and reqG G) B))`
    // (first-order logic equivalence since `v` is fresh and not free in `reqG`) so Z3 E-matching
    // triggers on `frame_outside` / `mem_unchanged_all` / quantified postconditions immediately.
    if (term.startsWith("(forall ((")) {
      const bindersEnd = term.indexOf(")) ");
      if (bindersEnd > 0) {
        const prefix = term.slice(0, bindersEnd + 3);
        const body = term.slice(bindersEnd + 3, term.length - 1);
        if (body.startsWith("(=> ")) {
          return prefix + "(=> " + reqG + " " + body + "))";
        }
        return prefix + "(=> " + reqG + " " + body + "))";
      }
    }
    return "(=> " + reqG + " " + term + ")";
  };
  for (let i = 0; i < cSpec.ensures.length; i++) {
    const ens = lowerExprChecked(cSpec.ensures[i] as SpecExpr, calleePostCtx);
    if (ens === null) {
      return { ok: false, code: "prove-lower-error", message: `cannot lower callee ensures[${String(i)}]` };
    }
    if (ens.safe !== "true") {
      st.safetyObligations.push(reqGuard !== null ? "(=> " + reqGuard + " " + ens.safe + ")" : ens.safe);
    }
    const guarded = guardEnsTerm(reqGuard, ens.term);
    st.path.push(guarded);
    chargeChars(st.termBudget, guarded.length);
  }
  return { ok: true };
}

function applyCalleeSummary(
  st: SymState,
  summary: CalleeSummaryHint,
  baseCtx: LowerCtx,
  isCall: boolean,
  siteOffset: number,
  preCallSink: PreCallObligation[] | null,
): { ok: true } | { ok: false; code: string; message: string } {
  if (!st.overApproximated) {
    st.exactSnapshot = {
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathLen: st.path.length,
    };
    st.overApproximated = true;
  }
  if (summary.hoare !== undefined) {
    return applyX64HoareCalleeSummary(st, summary, baseCtx, isCall, siteOffset, preCallSink);
  }
  const curRsp = st.regs.get("rsp") as string;
  const callerPrivBytes = baseCtx.spec.stackBytes + baseCtx.spec.redZoneBytes;
  const callerPrivLo = callerPrivBytes > 0 ? "(bvsub s0_rsp " + bv64Int(callerPrivBytes) + ")" : null;
  const retSlotLo = isCall ? "(bvsub " + curRsp + " " + bv64Int(8) + ")" : null;
  const calleePrivBytes = summary.stackBytes ?? 0;
  const calleeRsp = isCall ? (retSlotLo as string) : curRsp;
  const calleePrivLo = calleePrivBytes > 0 ? "(bvsub " + calleeRsp + " " + bv64Int(calleePrivBytes) + ")" : null;
  // For non-tail CALL, the callee enters with `rsp = curRsp - 8` (after CALL pushes the 8-byte return address).
  let calleePreState: SymState = st;
  if (isCall) {
    const calleePreRegs = new Map(st.regs);
    calleePreRegs.set("rsp", calleeRsp);
    calleePreState = { ...st, regs: calleePreRegs };
  }
  const preCtx: LowerCtx = { ...baseCtx, curState: calleePreState, vars: new Map<string, string>() };
  const preGoals: string[] = [];
  for (let i = 0; i < summary.requires.length; i++) {
    const req = lowerExprChecked(summary.requires[i] as SpecExpr, preCtx);
    if (req === null) return { ok: false, code: "prove-lower-error", message: "cannot lower callee_summary.requires" };
    preGoals.push(req.term);
  }
  const hasCalleePtrParam =
    summary.implicitParams !== undefined && summary.implicitParams.some((ip) => ip.kind === "ptr");
  if (!isCall) {
    preGoals.push("(= " + curRsp + " s0_rsp)");
    if (st.mem !== "s0_mem") {
      for (let rb = 0; rb < 8; rb++) {
        const ra = rb === 0 ? "s0_rsp" : "(bvadd s0_rsp " + bv64Int(rb) + ")";
        preGoals.push("(= (select " + st.mem + " " + ra + ") (select s0_mem " + ra + "))");
      }
    }
  } else {
    preGoals.push("(bvuge " + curRsp + " " + bv64Int(8) + ")");
    preGoals.push(
      callerPrivLo !== null
        ? "(and (bvuge " + (retSlotLo as string) + " " + callerPrivLo + ") (bvule " + curRsp + " s0_rsp))"
        : "false",
    );
    st.memAccesses.push({
      addr: retSlotLo as string,
      width: 8,
      requiredAlign: 1,
      write: true,
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathSnapshot: st.path.slice(),
    });
  }
  if (calleePrivBytes > 0 || hasCalleePtrParam) {
    preGoals.push("(bvuge " + calleeRsp + " " + bv64Int(calleePrivBytes + 16) + ")");
    preGoals.push("(bvule " + calleeRsp + " #xffffffffffff0000)");
  }
  if (calleePrivLo !== null) {
    preGoals.push(
      callerPrivLo !== null
        ? "(and (bvuge " + calleePrivLo + " " + callerPrivLo + ") (bvule " + calleeRsp + " s0_rsp))"
        : "false",
    );
    st.memAccesses.push({
      addr: calleePrivLo,
      width: calleePrivBytes,
      requiredAlign: 1,
      write: false,
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathSnapshot: st.path.slice(),
    });
    st.memAccesses.push({
      addr: calleePrivLo,
      width: calleePrivBytes,
      requiredAlign: 1,
      write: true,
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathSnapshot: st.path.slice(),
    });
  }
  const x64PtrIntervals = new Map<string, { base: string; span: string; end: string }>();
  if (summary.implicitParams !== undefined) {
    const readImplicitSpan64 = (
      spanReg: string | null,
      spanMinusReg: string | null | undefined,
      spanSort: SpecSort | null,
      fixedSpan: number | null,
    ): string | null => {
      if (spanReg !== null) {
        const raw = readReg(calleePreState, spanReg);
        if (raw === null) return null;
        if (spanMinusReg !== undefined && spanMinusReg !== null) {
          if (spanSort !== "u64") return null;
          const minusRaw = readReg(calleePreState, spanMinusReg);
          if (minusRaw === null) return null;
          return "(bvsub " + raw + " " + minusRaw + ")";
        }
        if (spanSort === "u32") return "((_ zero_extend 32) " + raw + ")";
        if (spanSort === "u8") return "((_ zero_extend 56) " + raw + ")";
        return raw;
      }
      if (fixedSpan !== null) return bv64Int(fixedSpan);
      return null;
    };
    const calleeStackLo = calleePrivLo ?? calleeRsp;
    const calleeRetHi = isCall ? curRsp : "(bvadd " + curRsp + " " + bv64Int(8) + ")";
    for (let i = 0; i < summary.implicitParams.length; i++) {
      const ip = summary.implicitParams[i] as NonNullable<CalleeSummaryHint["implicitParams"]>[number];
      const rawArgTerm = readReg(calleePreState, ip.reg);
      if (rawArgTerm === null) {
        return { ok: false, code: "prove-binding-error", message: `invalid callee implicit parameter register '${ip.reg}'` };
      }
      if (ip.kind === "int") {
        let argTerm = rawArgTerm;
        if (ip.minusReg !== undefined && ip.minusReg !== null) {
          if (ip.sort !== "u64") {
            return { ok: false, code: "prove-binding-error", message: `callee implicit parameter '${ip.reg}' minus_reg requires u64 sort` };
          }
          const minusTerm = readReg(calleePreState, ip.minusReg);
          if (minusTerm === null) {
            return { ok: false, code: "prove-binding-error", message: `invalid callee implicit parameter minus_reg '${ip.minusReg}'` };
          }
          argTerm = "(bvsub " + rawArgTerm + " " + minusTerm + ")";
        }
        if (ip.min !== null) preGoals.push("(bvuge " + argTerm + " " + u65ToSmt(ip.min, ip.sort) + ")");
        if (ip.max !== null) preGoals.push("(bvule " + argTerm + " " + u65ToSmt(ip.max, ip.sort) + ")");
      } else {
        const argTerm = rawArgTerm;
        const spanTerm = readImplicitSpan64(ip.spanReg, ip.spanMinusReg, ip.spanSort, ip.fixedSpan);
        if (spanTerm === null) {
          return { ok: false, code: "prove-callee-binding-mismatch", message: `callee pointer '${ip.reg}' has no bounded span` };
        }
        if (!ip.nullable) preGoals.push("(not (= " + argTerm + " " + bv64Int(0) + "))");
        const ipAlign = ip.align !== undefined && ip.align > 1 ? ip.align : 1;
        if (ipAlign > 1) {
          const alignPred = "(= (bvand " + argTerm + " " + bv64Int(ipAlign - 1) + ") " + bv64Int(0) + ")";
          preGoals.push(ip.nullable ? "(or (= " + argTerm + " " + bv64Int(0) + ") " + alignPred + ")" : alignPred);
        }
        const endExpr = "(bvadd " + argTerm + " " + spanTerm + ")";
        preGoals.push("(bvuge " + endExpr + " " + argTerm + ")");
        // Match the isolated callee proof's `[privLo, s0_rsp + 8)` separation for every pointer
        // parameter (read, write, and readwrite), covering both the callee's private stack and
        // its 8-byte return-address slot.
        preGoals.push(
          "(or (bvule " + endExpr + " " + calleeStackLo + ") (bvuge " + argTerm + " " + calleeRetHi + ") (= " + spanTerm + " " + bv64Int(0) + "))",
        );
        if (ip.name !== undefined) {
          x64PtrIntervals.set(ip.name, { base: argTerm, span: spanTerm, end: endExpr });
        }
        if (ip.access === "read" || ip.access === "readwrite") {
          st.memAccesses.push({
            addr: argTerm,
            width: 0,
            widthExpr: spanTerm,
            requiredAlign: ipAlign,
            write: false,
            declCount: st.decls.length,
            defCount: st.defs.length,
            pathSnapshot: st.path.slice(),
          });
        }
        if (ip.access === "write" || ip.access === "readwrite") {
          st.memAccesses.push({
            addr: argTerm,
            width: 0,
            widthExpr: spanTerm,
            requiredAlign: ipAlign,
            write: true,
            declCount: st.decls.length,
            defCount: st.defs.length,
            pathSnapshot: st.path.slice(),
          });
        }
      }
    }
  }
  if (summary.disjointPairs !== undefined && summary.disjointPairs.length > 0) {
    for (let i = 0; i < summary.disjointPairs.length; i++) {
      const pair = summary.disjointPairs[i] as [string, string];
      const a = x64PtrIntervals.get(pair[0]);
      const b = x64PtrIntervals.get(pair[1]);
      if (a === undefined || b === undefined) {
        return {
          ok: false,
          code: "prove-callee-binding-mismatch",
          message: `callee memory.disjoint_pairs references unbound pointer '${pair[0]}' or '${pair[1]}'`,
        };
      }
      preGoals.push(
        "(or (= " + a.span + " " + bv64Int(0) + ") (= " + b.span + " " + bv64Int(0) + ") (bvule " + a.end + " " + b.base + ") (bvule " + b.end + " " + a.base + "))",
      );
    }
  }
  if (preCallSink !== null) {
    if (preGoals.length > 0) {
      preCallSink.push({
        siteOffset,
        target: summary.target,
        isCall,
        decls: st.decls.slice(),
        defs: st.defs.slice(),
        path: st.path.slice(),
        goals: preGoals,
      });
    }
  } else {
    for (let i = 0; i < preGoals.length; i++) st.safetyObligations.push(preGoals[i] as string);
  }
  const preVars = new Map<string, string>();
  for (const [rName, rVal] of st.regs) {
    preVars.set("__pre_" + rName, rName === "rsp" ? calleeRsp : rVal);
  }
  const retAddrSym = retSlotLo === null ? null : "ra_" + String(st.nextSym.n);
  let pushMem: string | null = null;
  if (retSlotLo !== null && retAddrSym !== null) {
    st.nextSym.n += 1;
    const raDecl = "(declare-const " + retAddrSym + " (_ BitVec 64))";
    st.decls.push(raDecl);
    chargeChars(st.termBudget, raDecl.length);
    let m = st.mem;
    for (let b = 0; b < 8; b++) {
      m = "(store " + m + " " + retSlotByteAddr(retSlotLo, b) + " " + retAddrByte(retAddrSym, b) + ")";
    }
    pushMem = bindMem(st, m);
  }
  let memHavocked = false;
  for (let i = 0; i < summary.clobbers.length; i++) {
    const cl = summary.clobbers[i] as string;
    if (cl === "mem") {
      const sym = "um_" + String(st.nextSym.n);
      st.nextSym.n += 1;
      const decl = "(declare-const " + sym + " (Array (_ BitVec 64) (_ BitVec 8)))";
      st.decls.push(decl);
      chargeChars(st.termBudget, decl.length);
      st.mem = sym;
      memHavocked = true;
    } else if (cl === "flags" || cl === "rflags" || cl === "eflags") {
      // Flags are unconditionally havoced below.
    } else if (/^k[0-7]$/.test(cl)) {
      if (st.kregs !== null) {
        const ki = Number(cl.slice(1));
        if (ki >= 0 && ki < 8) st.kregs[ki] = freshUndefBv(st, 64);
      }
    } else {
      const vecIdx = parseVecRegIndex(cl);
      if (vecIdx >= 0) {
        if (st.vecs !== null && st.vecBits > 0) {
          const vn = "xmm" + String(vecIdx);
          if (st.vecs.has(vn)) st.vecs.set(vn, freshUndefBv(st, st.vecBits));
        }
      } else {
        const info = lookupSubReg(cl);
        if (info !== null) {
          st.regs.set(info.base, freshUndefBv(st, 64));
        } else {
          return {
            ok: false,
            code: "prove-unmodeled-clobber",
            message: `callee summary clobber '${cl}' is not modeled by the prover`,
          };
        }
      }
    }
  }
  st.cf = freshUndefBool(st);
  st.zf = freshUndefBool(st);
  st.sf = freshUndefBool(st);
  st.of = freshUndefBool(st);
  if (pushMem !== null && retAddrSym !== null && retSlotLo !== null) {
    if (!memHavocked) {
      st.mem = pushMem;
    } else {
      for (let b = 0; b < 8; b++) {
        const eq = "(= (select " + st.mem + " " + retSlotByteAddr(retSlotLo, b) + ") " + retAddrByte(retAddrSym, b) + ")";
        st.path.push(eq);
        chargeChars(st.termBudget, eq.length);
      }
    }
  }
  const postCtx: LowerCtx = { ...baseCtx, curState: st, vars: preVars };
  for (let i = 0; i < summary.ensures.length; i++) {
    const ens = lowerExprChecked(summary.ensures[i] as SpecExpr, postCtx);
    if (ens === null) return { ok: false, code: "prove-lower-error", message: "cannot lower callee_summary.ensures" };
    st.path.push(ens.term);
  }
  const minCallBytes = (isCall ? 8 : 0) + Math.max(calleePrivBytes, 128);
  const preCallMem = st.mem;
  const nextMem = "um_" + String(st.nextSym.n);
  st.nextSym.n += 1;
  const memDecl = "(declare-const " + nextMem + " (Array (_ BitVec 64) (_ BitVec 8)))";
  st.decls.push(memDecl);
  chargeChars(st.termBudget, memDecl.length);
  const fa = "fa_" + String(baseCtx.nextQuantId.n);
  baseCtx.nextQuantId.n += 1;
  const callLo = "(bvsub " + curRsp + " " + bv64Int(minCallBytes) + ")";
  const outCallWin =
    "(ite (bvuge " + curRsp + " " + bv64Int(minCallBytes) + ") " +
      "(or (bvult " + fa + " " + callLo + ") (bvuge " + fa + " " + curRsp + ")) " +
      "(and (bvuge " + fa + " " + curRsp + ") (bvult " + fa + " " + callLo + ")))";
  let preserveGuard: string;
  if (callerPrivBytes === 0) {
    preserveGuard = "(and (bvuge " + fa + " " + curRsp + ") " + outCallWin + ")";
  } else {
    const rsp0 = baseCtx.entryState.regs.get("rsp") as string;
    const privLo = "(bvsub " + rsp0 + " " + bv64Int(callerPrivBytes) + ")";
    const outCallerBelowRsp = "(or (bvult " + fa + " " + privLo + ") (bvuge " + fa + " " + curRsp + "))";
    preserveGuard = "(and " + outCallWin + " " + outCallerBelowRsp + ")";
  }
  const frameAx =
    preCallSink === null
      ? "(= " + nextMem + " " + preCallMem + ")"
      : "(forall ((" + fa + " (_ BitVec 64))) (=> " + preserveGuard +
        " (= (select " + nextMem + " " + fa + ") (select " + preCallMem + " " + fa + "))))";
  st.path.push(frameAx);
  chargeChars(st.termBudget, frameAx.length);
  st.mem = nextMem;
  return { ok: true };
}

function evalDecodedX64MemAddr(st: SymState, ins: DecodedInsn): string | null {
  const m = ins.memAccess[0];
  if (m === undefined) return null;
  if (m.ripRelative) {
    if (st.codeVa === null) return null;
    const va = st.codeVa + ins.offset + ins.length + m.disp;
    if (!Number.isSafeInteger(va) || va < 0) return null;
    return x64RelocVaExpr(va, st.isPie);
  }
  let addr: string | null = null;
  if (m.base !== null) {
    const b = readReg(st, m.base);
    if (b === null) return null;
    addr = b;
  }
  if (m.index !== null) {
    const idx = readReg(st, m.index);
    if (idx === null) return null;
    const scaled = m.scale === 1 ? idx : "(bvmul " + idx + " " + bv64Int(m.scale) + ")";
    addr = addr === null ? scaled : "(bvadd " + addr + " " + scaled + ")";
  }
  if (m.disp !== 0 || addr === null) {
    const d = m.disp >= 0
      ? bv64Int(m.disp)
      : "(bvneg " + bv64Int(-m.disp) + ")";
    addr = addr === null ? d : "(bvadd " + addr + " " + d + ")";
  }
  return bindBv(st, 64, addr);
}

function stepIrInsn(
  st: SymState,
  lifted: LiftedInsn,
  codeLen: number,
  reqAlignByOffset: ReadonlyMap<number, number> | null = null,
  fragmentExitSet: ReadonlySet<number> | null = null,
  calleeCtx: CalleeExecCtx | null = null,
  jtCtx: X64SmtJumpTableCtx | null = null,
  decodedByOffset: ReadonlyMap<number, DecodedInsn> | null = null,
): StepResult {
  if (isX64FpMnemonic(lifted.opName) && decodedByOffset !== null) {
    const decIns = decodedByOffset.get(lifted.offset);
    if (decIns !== undefined) {
      const sFp = cloneState(st);
      sFp.loc = { kind: "at", offset: lifted.offset + lifted.length };
      const insnReqAlign = reqAlignByOffset !== null ? (reqAlignByOffset.get(lifted.offset) ?? 1) : 1;
      const fpRes = stepX64FpInsn(decIns, {
        vecBits: sFp.vecBits,
        rm: sFp.fpRoundingMode ?? "RNE",
        readXmm: (r) => {
          const base = canonicalVecReg(r);
          return base !== null && sFp.vecs !== null ? (sFp.vecs.get(base) ?? null) : null;
        },
        writeXmm: (r, val) => {
          const base = canonicalVecReg(r);
          if (base === null || sFp.vecs === null || !sFp.vecs.has(base)) return false;
          sFp.vecs.set(base, bindBv(sFp, sFp.vecBits, val));
          return true;
        },
        readGpr: (r) => readReg(sFp, r),
        writeGpr: (r, val) => writeReg(sFp, r, val),
        readKmask: (kIdx) => {
          if (sFp.kregs === null || kIdx < 1 || kIdx >= sFp.kregs.length) return null;
          return sFp.kregs[kIdx] ?? null;
        },
        loadMemOperand: (di, bw, elemBytes) => {
          const addr = evalDecodedX64MemAddr(sFp, di);
          if (addr === null) return null;
          const hasMask = di.evexMask !== undefined && di.evexMask >= 1 && di.evexMask <= 7 && elemBytes !== undefined;
          let maskExpr: string | undefined;
          if (hasMask) {
            if (sFp.kregs === null) return null;
            maskExpr = sFp.kregs[di.evexMask as number];
            if (maskExpr === undefined) return null;
          }
          sFp.memAccesses.push({
            addr,
            width: bw,
            requiredAlign: insnReqAlign,
            write: false,
            maskExpr,
            elemBytes: hasMask ? elemBytes : undefined,
            declCount: sFp.decls.length,
            defCount: sFp.defs.length,
            pathSnapshot: sFp.path.slice(),
          });
          if (sFp.roTableLemmas !== null) attachX64RoTableLemmas(sFp, addr, bw);
          if (maskExpr !== undefined && elemBytes !== undefined) {
            return loadMemBytesLeMasked(sFp.mem, addr, bw, maskExpr, elemBytes);
          }
          return loadMemBytesLe(sFp.mem, addr, bw);
        },
        storeMemOperand: (di, val, bw, elemBytes) => {
          const addr = evalDecodedX64MemAddr(sFp, di);
          if (addr === null) return false;
          const hasMask = di.evexMask !== undefined && di.evexMask >= 1 && di.evexMask <= 7 && elemBytes !== undefined;
          let maskExpr: string | undefined;
          if (hasMask) {
            if (sFp.kregs === null) return false;
            maskExpr = sFp.kregs[di.evexMask as number];
            if (maskExpr === undefined) return false;
          }
          sFp.memAccesses.push({
            addr,
            width: bw,
            requiredAlign: insnReqAlign,
            write: true,
            maskExpr,
            elemBytes: hasMask ? elemBytes : undefined,
            declCount: sFp.decls.length,
            defCount: sFp.defs.length,
            pathSnapshot: sFp.path.slice(),
          });
          if (maskExpr !== undefined && elemBytes !== undefined) {
            sFp.mem = storeMemBytesLeMasked(sFp, sFp.mem, addr, val, bw, maskExpr, elemBytes);
            return true;
          }
          const nextMem = "x64_fpm_" + String(sFp.nextSym.n);
          sFp.nextSym.n += 1;
          sFp.decls.push("(declare-const " + nextMem + " (Array (_ BitVec 64) (_ BitVec 8)))");
          const stored = storeMemBytesLe(sFp.mem, addr, val, bw);
          sFp.defs.push("(= " + nextMem + " " + stored + ")");
          sFp.mem = nextMem;
          return true;
        },
        setFlags: (zf, cf, _pf, sf, of) => {
          sFp.zf = bindBool(sFp, zf);
          sFp.cf = bindBool(sFp, cf);
          sFp.sf = bindBool(sFp, sf);
          sFp.of = bindBool(sFp, of);
        },
        freshBv: (bits, constraint, exact) => {
          if (exact !== true && !sFp.overApproximated) {
            sFp.exactSnapshot = {
              declCount: sFp.decls.length,
              defCount: sFp.defs.length,
              pathLen: sFp.path.length,
            };
            sFp.overApproximated = true;
          }
          const sym = "x64_fpbv_" + String(sFp.nextSym.n);
          sFp.nextSym.n += 1;
          const decl = "(declare-const " + sym + " (_ BitVec " + String(bits) + "))";
          const c = constraint(sym);
          chargeChars(sFp.termBudget, decl.length + c.length);
          if (sFp.termBudget.remaining < 0) return null;
          sFp.decls.push(decl);
          sFp.path.push(c);
          return sym;
        },
        bindBv: (bits, expr) => bindBv(sFp, bits, expr),
      });
      if (fpRes.handled) {
        if (!fpRes.ok) {
          return { ok: false, code: fpRes.code, message: `${fpRes.message} at offset 0x${lifted.offset.toString(16)}` };
        }
        return { ok: true, next: [sFp] };
      }
    }
  }

  const tierCheck = requireTierForConsumer(lifted, "prover");
  if (!tierCheck.ok) {
    return {
      ok: false,
      code: "prove-unmodeled-insn",
      message: `prover refused havoc-tier x86-64 instruction '${lifted.opName}' at offset 0x${lifted.offset.toString(16)}: ${tierCheck.message}`,
    };
  }

  const s = cloneState(st);
  s.loc = { kind: "at", offset: lifted.offset + lifted.length };
  const tmps = new Map<number, string>();
  const insnRequiredAlign = reqAlignByOffset !== null ? (reqAlignByOffset.get(lifted.offset) ?? 1) : 1;
  const prevMemAccessCount = s.memAccesses.length;

  for (let i = 0; i < lifted.stmts.length; i++) {
    const stmt = lifted.stmts[i] as IrStmt;
    switch (stmt.kind) {
      case "nop":
        break;
      case "ret":
        s.loc = { kind: "returned" };
        return { ok: true, next: [s] };
      case "repneScasb": {
        // Intel SDM Vol. 2B `repne scasb` (`f2 ae`) with DF = 0 (System V ABI; `std` is refused).
        const rdi0 = s.regs.get("rdi") as string;
        const rcx0 = s.regs.get("rcx") as string;
        const al = readReg(s, "al") as string;
        const zero64 = bv64Int(0);
        const one64 = bv64Int(1);

        // Branch 0: rcx == 0 -> no-op (flags and registers untouched, zero memory reads).
        const sZero = cloneState(s);
        sZero.path.push("(= " + rcx0 + " " + zero64 + ")");

        // Branch 1: rcx > 0 and byte `al` is found at first index `k < rcx`.
        const sFound = cloneState(s);
        const k = freshUndefBv(sFound, 64);
        const qvFound = "sc_" + String(sFound.nextSym.n);
        sFound.nextSym.n += 1;
        sFound.path.push("(bvugt " + rcx0 + " " + zero64 + ")");
        sFound.path.push("(bvult " + k + " " + rcx0 + ")");
        sFound.path.push("(= (select " + sFound.mem + " (bvadd " + rdi0 + " " + k + ")) " + al + ")");
        sFound.path.push(
          "(forall ((" + qvFound + " (_ BitVec 64))) (=> (bvult " + qvFound + " " + k + ") (not (= (select " + sFound.mem + " (bvadd " + rdi0 + " " + qvFound + ")) " + al + "))))",
        );
        const kPlus1 = bindBv(sFound, 64, "(bvadd " + k + " " + one64 + ")");
        sFound.memAccesses.push({
          addr: rdi0,
          width: 1,
          widthExpr: kPlus1,
          requiredAlign: 1,
          write: false,
          declCount: sFound.decls.length,
          defCount: sFound.defs.length,
          pathSnapshot: sFound.path.slice(),
        });
        sFound.regs.set("rdi", bindBv(sFound, 64, "(bvadd " + rdi0 + " " + kPlus1 + ")"));
        sFound.regs.set("rcx", bindBv(sFound, 64, "(bvsub " + rcx0 + " " + kPlus1 + ")"));
        sFound.zf = "true";
        sFound.cf = "false";
        sFound.sf = "false";
        sFound.of = "false";

        // Branch 2: rcx > 0 and byte `al` does not appear in `[rdi0, rdi0 + rcx0)`.
        const sNotFound = cloneState(s);
        const qvMiss = "sc_" + String(sNotFound.nextSym.n);
        sNotFound.nextSym.n += 1;
        sNotFound.path.push("(bvugt " + rcx0 + " " + zero64 + ")");
        sNotFound.path.push(
          "(forall ((" + qvMiss + " (_ BitVec 64))) (=> (bvult " + qvMiss + " " + rcx0 + ") (not (= (select " + sNotFound.mem + " (bvadd " + rdi0 + " " + qvMiss + ")) " + al + "))))",
        );
        sNotFound.memAccesses.push({
          addr: rdi0,
          width: 1,
          widthExpr: rcx0,
          requiredAlign: 1,
          write: false,
          declCount: sNotFound.decls.length,
          defCount: sNotFound.defs.length,
          pathSnapshot: sNotFound.path.slice(),
        });
        sNotFound.regs.set("rdi", bindBv(sNotFound, 64, "(bvadd " + rdi0 + " " + rcx0 + ")"));
        sNotFound.regs.set("rcx", zero64);
        sNotFound.zf = "false";
        sNotFound.cf = freshUndefBool(sNotFound);
        sNotFound.sf = freshUndefBool(sNotFound);
        sNotFound.of = freshUndefBool(sNotFound);

        return { ok: true, next: [sZero, sFound, sNotFound] };
      }
      case "divU64": {
        const divTerm = lowerIrExpr(s, st, tmps, stmt.divisor);
        if (divTerm === null) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled divU64 divisor at 0x${lifted.offset.toString(16)}` };
        }
        const rax0 = s.regs.get("rax") as string;
        const rdx0 = s.regs.get("rdx") as string;
        const zero64 = bv64Int(0);
        // Intel SDM Vol. 2A `DIV r/m64`: faults with #DE iff divisor == 0 OR quotient >= 2^64 (iff rdx >= divisor).
        s.safetyObligations.push("(not (= " + divTerm + " " + zero64 + "))");
        s.safetyObligations.push("(bvult " + rdx0 + " " + divTerm + ")");
        // Fast exact 64-bit form when rdx is known 0 (`xor edx, edx` -> `(= t_X #x0)` or `(bvxor x x)`),
        // otherwise full 128-bit `rdx:rax / divTerm`.
        let rdxIsZero = rdx0 === zero64;
        if (!rdxIsZero) {
          const defRhsMap = new Map<string, string>();
          for (let di = 0; di < s.defs.length; di++) {
            const df = s.defs[di] as string;
            if (df.startsWith("(= ") && df.endsWith(")")) {
              const sp = df.indexOf(" ", 3);
              if (sp > 3) defRhsMap.set(df.slice(3, sp), df.slice(sp + 1, df.length - 1));
            }
          }
          let curRhs = defRhsMap.get(rdx0);
          if (curRhs !== undefined) {
            const mZe = curRhs.match(/^\(\(_ zero_extend 32\) (t_\d+)\)$/);
            if (mZe !== null) curRhs = defRhsMap.get(mZe[1] as string);
            if (curRhs === zero64 || curRhs === "#x00000000") {
              rdxIsZero = true;
            } else if (curRhs !== undefined) {
              const mXor = curRhs.match(/^\(bvxor ([^ ]+) ([^ ]+)\)$/);
              if (mXor !== null) {
                const a = mXor[1] as string;
                const b = mXor[2] as string;
                if (a === b || (defRhsMap.has(a) && defRhsMap.get(a) === defRhsMap.get(b))) {
                  rdxIsZero = true;
                }
              }
            }
          }
        }
        if (rdxIsZero) {
          const divDef = s.defs.find((d) => d.startsWith("(= " + divTerm + " "));
          const dIs255 =
            divTerm === "#x00000000000000ff" ||
            divDef === "(= " + divTerm + " #x00000000000000ff)" ||
            divDef === "(= " + divTerm + " ((_ zero_extend 32) #x000000ff))";
          if (dIs255) {
            // Exact Euclidean division characterization for 64-bit unsigned division by 255:
            // `rax0 == (q << 8) - q + r && r < 255 && q <= floor((2^64 - 1) / 255)` uniquely determines `(q, r)`
            // without bit-blasting a 64x64 hardware divider in Z3.
            const q = freshUndefBv(s, 64);
            const r = freshUndefBv(s, 64);
            const qMul255 = "(bvsub (bvshl " + q + " #x0000000000000008) " + q + ")";
            s.path.push("(bvule " + q + " #x0101010101010101)");
            s.path.push("(bvult " + r + " #x00000000000000ff)");
            s.path.push("(bvuge (bvadd " + qMul255 + " " + r + ") " + qMul255 + ")");
            s.path.push("(= " + rax0 + " (bvadd " + qMul255 + " " + r + "))");
            s.regs.set("rax", q);
            s.regs.set("rdx", r);
          } else {
            s.regs.set("rax", bindBv(s, 64, "(bvudiv " + rax0 + " " + divTerm + ")"));
            s.regs.set("rdx", bindBv(s, 64, "(bvurem " + rax0 + " " + divTerm + ")"));
          }
        } else {
          const num128 = "(concat " + rdx0 + " " + rax0 + ")";
          const den128 = "((_ zero_extend 64) " + divTerm + ")";
          s.regs.set("rax", bindBv(s, 64, "((_ extract 63 0) (bvudiv " + num128 + " " + den128 + "))"));
          s.regs.set("rdx", bindBv(s, 64, "((_ extract 63 0) (bvurem " + num128 + " " + den128 + "))"));
        }
        s.cf = freshUndefBool(s);
        s.zf = freshUndefBool(s);
        s.sf = freshUndefBool(s);
        s.of = freshUndefBool(s);
        break;
      }
      case "mulWide": {
        const rhsTerm = lowerIrExpr(s, st, tmps, stmt.rhs);
        if (rhsTerm === null) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mulWide operand at 0x${lifted.offset.toString(16)}` };
        }
        const rax0 = s.regs.get("rax") as string;
        const rdx0 = s.regs.get("rdx") as string;
        const w = stmt.width;
        const w2 = w * 2;
        const ext = stmt.signed ? "sign_extend" : "zero_extend";
        const aTerm = w === 64 ? rax0 : "((_ extract " + String(w - 1) + " 0) " + rax0 + ")";
        const prod = bindBv(s, w2, "(bvmul ((_ " + ext + " " + String(w) + ") " + aTerm + ") ((_ " + ext + " " + String(w) + ") " + rhsTerm + "))");
        const lo = bindBv(s, w, "((_ extract " + String(w - 1) + " 0) " + prod + ")");
        const hi = bindBv(s, w, "((_ extract " + String(w2 - 1) + " " + String(w) + ") " + prod + ")");
        if (w === 8) {
          s.regs.set("rax", bindBv(s, 64, "(concat ((_ extract 63 16) " + rax0 + ") " + prod + ")"));
        } else if (w === 16) {
          s.regs.set("rax", bindBv(s, 64, "(concat ((_ extract 63 16) " + rax0 + ") " + lo + ")"));
          s.regs.set("rdx", bindBv(s, 64, "(concat ((_ extract 63 16) " + rdx0 + ") " + hi + ")"));
        } else if (w === 32) {
          s.regs.set("rax", bindBv(s, 64, "((_ zero_extend 32) " + lo + ")"));
          s.regs.set("rdx", bindBv(s, 64, "((_ zero_extend 32) " + hi + ")"));
        } else {
          s.regs.set("rax", lo);
          s.regs.set("rdx", hi);
        }
        const ofCf = stmt.signed
          ? bindBool(s, "(not (= ((_ sign_extend " + String(w) + ") " + lo + ") " + prod + "))")
          : bindBool(s, "(not (= " + hi + " " + bvLit(0, w) + "))");
        s.cf = ofCf;
        s.of = ofCf;
        s.zf = freshUndefBool(s);
        s.sf = freshUndefBool(s);
        break;
      }
      case "divWide": {
        const denTerm = lowerIrExpr(s, st, tmps, stmt.divisor);
        if (denTerm === null) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled divWide divisor at 0x${lifted.offset.toString(16)}` };
        }
        const rax0 = s.regs.get("rax") as string;
        const rdx0 = s.regs.get("rdx") as string;
        const w = stmt.width;
        const w2 = w * 2;
        const num =
          w === 8
            ? bindBv(s, 16, "((_ extract 15 0) " + rax0 + ")")
            : w === 64
              ? bindBv(s, 128, "(concat " + rdx0 + " " + rax0 + ")")
              : bindBv(
                  s,
                  w2,
                  "(concat ((_ extract " + String(w - 1) + " 0) " + rdx0 + ") ((_ extract " + String(w - 1) + " 0) " + rax0 + "))",
                );
        // Intel SDM Vol. 2A `DIV` / `IDIV`: #DE on divisor == 0 or quotient out of representable width.
        s.safetyObligations.push("(not (= " + denTerm + " " + bvLit(0, w) + "))");
        let q: string;
        let r: string;
        if (!stmt.signed) {
          const numHi = "((_ extract " + String(w2 - 1) + " " + String(w) + ") " + num + ")";
          s.safetyObligations.push("(bvult " + numHi + " " + denTerm + ")");
          const den2 = "((_ zero_extend " + String(w) + ") " + denTerm + ")";
          q = bindBv(s, w, "((_ extract " + String(w - 1) + " 0) (bvudiv " + num + " " + den2 + "))");
          r = bindBv(s, w, "((_ extract " + String(w - 1) + " 0) (bvurem " + num + " " + den2 + "))");
        } else {
          const min2wHex = "#x8" + "0".repeat(w2 / 4 - 1);
          const negOneHex = "#x" + "f".repeat(w / 4);
          s.safetyObligations.push("(not (and (= " + num + " " + min2wHex + ") (= " + denTerm + " " + negOneHex + ")))");
          const den2 = "((_ sign_extend " + String(w) + ") " + denTerm + ")";
          const q2 = bindBv(s, w2, "(bvsdiv " + num + " " + den2 + ")");
          q = bindBv(s, w, "((_ extract " + String(w - 1) + " 0) " + q2 + ")");
          r = bindBv(s, w, "((_ extract " + String(w - 1) + " 0) (bvsrem " + num + " " + den2 + "))");
          s.safetyObligations.push("(= ((_ sign_extend " + String(w) + ") " + q + ") " + q2 + ")");
        }
        if (w === 8) {
          s.regs.set("rax", bindBv(s, 64, "(concat ((_ extract 63 16) " + rax0 + ") (concat " + r + " " + q + "))"));
        } else if (w === 16) {
          s.regs.set("rax", bindBv(s, 64, "(concat ((_ extract 63 16) " + rax0 + ") " + q + ")"));
          s.regs.set("rdx", bindBv(s, 64, "(concat ((_ extract 63 16) " + rdx0 + ") " + r + ")"));
        } else if (w === 32) {
          s.regs.set("rax", bindBv(s, 64, "((_ zero_extend 32) " + q + ")"));
          s.regs.set("rdx", bindBv(s, 64, "((_ zero_extend 32) " + r + ")"));
        } else {
          s.regs.set("rax", q);
          s.regs.set("rdx", r);
        }
        s.cf = freshUndefBool(s);
        s.zf = freshUndefBool(s);
        s.sf = freshUndefBool(s);
        s.of = freshUndefBool(s);
        break;
      }
      case "branch": {
        if (calleeCtx !== null) {
          const sum = calleeCtx.byTarget.get(stmt.target);
          if (sum !== undefined && sum.tailCall) {
            const app = applyCalleeSummary(s, sum, calleeCtx.baseCtx, false, lifted.offset, calleeCtx.preCallSink);
            if (!app.ok) return app;
            s.loc = { kind: "returned" };
            return { ok: true, next: [s] };
          }
        }
        if (fragmentExitSet !== null && fragmentExitSet.has(stmt.target)) {
          s.loc = { kind: "returned" };
          return { ok: true, next: [s] };
        }
        if (stmt.target < 0 || stmt.target >= codeLen) {
          return {
            ok: false,
            code: "prove-invalid-target",
            message: `jmp target ${String(stmt.target)} at 0x${lifted.offset.toString(16)} is outside routine slice [0, ${String(codeLen)})`,
          };
        }
        s.loc = { kind: "at", offset: stmt.target };
        return { ok: true, next: [s] };
      }
      case "jcc": {
        const tailSum = calleeCtx !== null ? calleeCtx.byTarget.get(stmt.target) : undefined;
        const targetIsTail = tailSum !== undefined && tailSum.tailCall;
        const targetIsExit = fragmentExitSet !== null && fragmentExitSet.has(stmt.target);
        if (!targetIsTail && !targetIsExit && (stmt.target < 0 || stmt.target >= codeLen)) {
          return {
            ok: false,
            code: "prove-invalid-target",
            message: `jcc target ${String(stmt.target)} at 0x${lifted.offset.toString(16)} is outside routine slice [0, ${String(codeLen)})`,
          };
        }
        const c = evalCond(s, stmt.cc);
        if (c === null) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled jcc condition '${stmt.cc}'` };
        }
        const takenArm = stmt.target === stmt.fallthrough ? 0 : 1;
        const t = cloneState(s);
        t.path.push(c);
        if (!t.overApproximated) {
          t.exactArms.push({ image_offset: lifted.offset, arm: takenArm });
          t.exactArmPrefixes.push({
            image_offset: lifted.offset,
            arm: takenArm,
            declCount: t.decls.length,
            defCount: t.defs.length,
            pathSnapshot: t.path.slice(),
          });
        } else {
          t.approxArms.push({ image_offset: lifted.offset, arm: takenArm });
        }
        if (targetIsTail && tailSum !== undefined && calleeCtx !== null) {
          const app = applyCalleeSummary(t, tailSum, calleeCtx.baseCtx, false, lifted.offset, calleeCtx.preCallSink);
          if (!app.ok) return app;
          t.loc = { kind: "returned" };
        } else {
          t.loc = targetIsExit ? { kind: "returned" } : { kind: "at", offset: stmt.target };
        }
        const f = cloneState(s);
        f.path.push("(not " + c + ")");
        if (!f.overApproximated) {
          f.exactArms.push({ image_offset: lifted.offset, arm: 0 });
          f.exactArmPrefixes.push({
            image_offset: lifted.offset,
            arm: 0,
            declCount: f.decls.length,
            defCount: f.defs.length,
            pathSnapshot: f.path.slice(),
          });
        } else {
          f.approxArms.push({ image_offset: lifted.offset, arm: 0 });
        }
        f.loc = { kind: "at", offset: stmt.fallthrough };
        return { ok: true, next: [t, f] };
      }
      case "let": {
        const val = lowerIrExpr(s, st, tmps, stmt.expr);
        if (val === null) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR expression '${stmt.expr.kind}' in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        tmps.set(stmt.id, bindBv(s, stmt.width, val));
        break;
      }
      case "writeReg": {
        if (stmt.value.kind === "bitscan" && (stmt.value.dir === "bsf" || stmt.value.dir === "bsr")) {
          const xRaw = lowerIrExpr(s, st, tmps, stmt.value.x);
          const idxRaw = lowerIrExpr(s, st, tmps, stmt.value);
          if (xRaw === null || idxRaw === null) {
            return {
              ok: false,
              code: "prove-unmodeled-insn",
              message: `unmodeled bitscan writeReg '${stmt.place.reg}' at 0x${lifted.offset.toString(16)}`,
            };
          }
          const bw = stmt.value.width;
          const isZero = bindBool(s, "(= " + xRaw + " " + bvLit(0, bw) + ")");
          const base = stmt.place.reg;
          const oldFull = s.regs.get(base);
          if (oldFull === undefined) {
            return { ok: false, code: "prove-unmodeled-insn", message: `unknown GPR '${base}'` };
          }
          let definedFull: string;
          if (bw === 64) {
            definedFull = idxRaw;
          } else if (bw === 32) {
            definedFull = "((_ zero_extend 32) " + idxRaw + ")";
          } else {
            // 16-bit bsf/bsr preserves upper 48 bits when source is non-zero!
            definedFull = "(concat ((_ extract 63 16) " + oldFull + ") " + idxRaw + ")";
          }
          // When source slice is 0, soundly havoc the ENTIRE 64-bit destination register.
          const havoc64 = freshUndefBv(s, 64);
          s.regs.set(base, bindBv(s, 64, "(ite " + isZero + " " + havoc64 + " " + definedFull + ")"));
          break;
        }
        const val = lowerIrExpr(s, st, tmps, stmt.value);
        if (val === null || !writeIrPlace(s, stmt.place, val)) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR writeReg '${stmt.place.reg}' in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        break;
      }
      case "writeVec": {
        const val = lowerVecExpr(s, st, tmps, stmt.value);
        if (val === null || !writeVecReg(s, stmt.reg, stmt.width, stmt.preserveUpper128, val, stmt.maskReg, stmt.zeroing, stmt.elemBits)) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR writeVec '${stmt.reg}' in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        break;
      }
      case "writeMask": {
        if (s.kregs === null) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `opmask write requires AVX-512 mask state at 0x${lifted.offset.toString(16)}`,
          };
        }
        const mv = lowerMaskExpr(s, st, tmps, stmt.value);
        if (mv === null) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR writeMask 'k${String(stmt.reg)}' in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        s.kregs[stmt.reg & 7] = bindBv(s, 64, mv);
        break;
      }
      case "vzeroUpper": {
        if (s.vecs === null || (s.vecBits !== 256 && s.vecBits !== 512)) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `vzeroupper needs the 256-bit or 512-bit vector model at 0x${lifted.offset.toString(16)}`,
          };
        }
        // Intel SDM Vol. 2C: `vzeroupper` zeroes bits [vecBits-1:128] of xmm0..xmm15 only (zmm16..zmm31 untouched).
        const upperZero = bvZeroN(s.vecBits - 128);
        for (let v = 0; v < VEC_REG_LIST.length; v++) {
          const key = VEC_REG_LIST[v] as string;
          const prev = s.vecs.get(key);
          if (prev === undefined) continue;
          s.vecs.set(key, bindBv(s, s.vecBits, "(concat " + upperZero + " ((_ extract 127 0) " + prev + "))"));
        }
        break;
      }
      case "storeVec": {
        const addr = calcIrAddr(s, stmt.addr);
        const val = lowerVecExpr(s, st, tmps, stmt.value);
        if (addr === null || val === null) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR storeVec in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        const boundAddr = bindBv(s, 64, addr);
        const hasMask = stmt.maskReg !== undefined && stmt.maskReg >= 1 && stmt.maskReg <= 7;
        let maskExpr: string | undefined;
        let elemBytes: number | undefined;
        if (hasMask) {
          if (s.kregs === null) {
            return {
              ok: false,
              code: "prove-unmodeled-insn",
              message: `masked storeVec requires AVX-512 mask state at 0x${lifted.offset.toString(16)}`,
            };
          }
          maskExpr = s.kregs[stmt.maskReg as number] as string;
          elemBytes = (stmt.elemBits ?? 8) / 8;
        }
        s.memAccesses.push({
          addr: boundAddr,
          width: stmt.bytes,
          requiredAlign: 1,
          write: true,
          maskExpr,
          elemBytes,
          declCount: s.decls.length,
          defCount: s.defs.length,
          pathSnapshot: s.path.slice(),
        });
        const srcVal = stmt.bytes * 8 === 128 || stmt.bytes * 8 === 256 || stmt.bytes * 8 === 512
          ? bindBv(s, stmt.bytes * 8, val)
          : bindBv(s, stmt.bytes * 8, "((_ extract " + String(stmt.bytes * 8 - 1) + " 0) " + val + ")");
        s.mem =
          maskExpr !== undefined && elemBytes !== undefined
            ? storeMemBytesLeMasked(s, s.mem, boundAddr, srcVal, stmt.bytes, maskExpr, elemBytes)
            : bindMem(s, storeMemBytesLe(s.mem, boundAddr, srcVal, stmt.bytes));
        break;
      }
      case "storeMask": {
        const addr = calcIrAddr(s, stmt.addr);
        const mv = lowerMaskExpr(s, st, tmps, stmt.value);
        if (addr === null || mv === null) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR storeMask in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        const boundAddr = bindBv(s, 64, addr);
        s.memAccesses.push({
          addr: boundAddr,
          width: stmt.bytes,
          requiredAlign: 1,
          write: true,
          declCount: s.decls.length,
          defCount: s.defs.length,
          pathSnapshot: s.path.slice(),
        });
        const srcVal = stmt.bytes === 8
          ? bindBv(s, 64, mv)
          : bindBv(s, stmt.bytes * 8, "((_ extract " + String(stmt.bytes * 8 - 1) + " 0) " + mv + ")");
        s.mem = bindMem(s, storeMemBytesLe(s.mem, boundAddr, srcVal, stmt.bytes));
        break;
      }
      case "store": {
        if (stmt.width !== 1 && stmt.width !== 2 && stmt.width !== 4 && stmt.width !== 8) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled store width ${String(stmt.width)}` };
        }
        const addr = calcIrAddr(s, stmt.addr);
        const val = lowerIrExpr(s, st, tmps, stmt.value);
        if (addr === null || val === null) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR store in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        const boundAddr = bindBv(s, 64, addr);
        s.memAccesses.push({
          addr: boundAddr,
          width: stmt.width,
          requiredAlign: 1,
          write: true,
          declCount: s.decls.length,
          defCount: s.defs.length,
          pathSnapshot: s.path.slice(),
        });
        s.mem = bindMem(s, storeMem(s.mem, boundAddr, bindBv(s, stmt.width * 8, val), stmt.width));
        break;
      }
      case "push": {
        const val = lowerIrExpr(s, st, tmps, stmt.value);
        if (val === null) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled push value at 0x${lifted.offset.toString(16)}` };
        }
        const newRsp = bindBv(s, 64, "(bvsub " + (s.regs.get("rsp") as string) + " " + bv64Int(8) + ")");
        s.regs.set("rsp", newRsp);
        s.memAccesses.push({
          addr: newRsp,
          width: 8,
          requiredAlign: 1,
          write: true,
          declCount: s.decls.length,
          defCount: s.defs.length,
          pathSnapshot: s.path.slice(),
        });
        s.mem = bindMem(s, storeMem(s.mem, newRsp, val, 8));
        break;
      }
      case "pop": {
        const curRsp = s.regs.get("rsp") as string;
        s.memAccesses.push({
          addr: curRsp,
          width: 8,
          requiredAlign: 1,
          write: false,
          declCount: s.decls.length,
          defCount: s.defs.length,
          pathSnapshot: s.path.slice(),
        });
        const val = loadMem(s.mem, curRsp, 8);
        s.regs.set("rsp", bindBv(s, 64, "(bvadd " + curRsp + " " + bv64Int(8) + ")"));
        if (!writeIrPlace(s, stmt.dst, val)) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled pop dst '${stmt.dst.reg}'` };
        }
        break;
      }
      case "setFlags": {
        if (!applyIrFlagSpec(s, st, tmps, stmt.spec)) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR flag spec '${stmt.spec.kind}' in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        break;
      }
      case "call":
        if (calleeCtx !== null) {
          const sum = calleeCtx.byTarget.get(stmt.target);
          if (sum !== undefined && !sum.tailCall) {
            const app = applyCalleeSummary(s, sum, calleeCtx.baseCtx, true, lifted.offset, calleeCtx.preCallSink);
            if (!app.ok) return app;
            break;
          }
        }
        if (fragmentExitSet !== null && fragmentExitSet.has(stmt.target)) {
          // Model CALL's architectural 8-byte return-address push before exiting the fragment:
          // decrement rsp by 8, require stack bounds on [rsp-8, rsp), and write a symbolic return address.
          const curRsp = s.regs.get("rsp") as string;
          const retSlotLo = "(bvsub " + curRsp + " " + bv64Int(8) + ")";
          s.safetyObligations.push("(bvuge " + curRsp + " " + bv64Int(8) + ")");
          s.memAccesses.push({
            addr: retSlotLo,
            width: 8,
            requiredAlign: 1,
            write: true,
            declCount: s.decls.length,
            defCount: s.defs.length,
            pathSnapshot: s.path.slice(),
          });
          const raSym = "ra_" + String(s.nextSym.n);
          s.nextSym.n += 1;
          const raDecl = "(declare-const " + raSym + " (_ BitVec 64))";
          s.decls.push(raDecl);
          chargeChars(s.termBudget, raDecl.length);
          let m = s.mem;
          for (let b = 0; b < 8; b++) {
            m = "(store " + m + " " + retSlotByteAddr(retSlotLo, b) + " " + retAddrByte(raSym, b) + ")";
          }
          s.mem = bindMem(s, m);
          s.regs.set("rsp", retSlotLo);
          s.loc = { kind: "returned", exitedViaCall: true };
          return { ok: true, next: [s] };
        }
        return {
          ok: false,
          code: "prove-unmodeled-insn",
          message: `unmodeled IR stmt 'call' in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
        };
      case "branchIndirect": {
        const tbl = jtCtx?.tablesByJmpOffset.get(lifted.offset);
        if (jtCtx === null || tbl === undefined) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled IR stmt 'branchIndirect' in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        const uniqueTargets: number[] = [];
        const seenTgt = new Set<number>();
        for (let k = 0; k < tbl.targetOffsets.length; k++) {
          const off = tbl.targetOffsets[k] as number;
          if (!seenTgt.has(off)) {
            seenTgt.add(off);
            uniqueTargets.push(off);
          }
        }
        if (uniqueTargets.length === 0 || uniqueTargets.length > MAX_X64_JT_ARMS) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `indirect jump target count exceeds bounded SMT dispatch limit at 0x${lifted.offset.toString(16)}`,
          };
        }
        const tgtRaw = lowerIrExpr(s, st, tmps, stmt.target);
        if (tgtRaw === null) {
          return {
            ok: false,
            code: "prove-unmodeled-insn",
            message: `unmodeled indirect jump target in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
          };
        }
        const tgtBv = bindBv(s, 64, tgtRaw);
        const allowedVas: string[] = [];
        for (let k = 0; k < uniqueTargets.length; k++) {
          allowedVas.push(x64RelocVaExpr(jtCtx.codeVa + (uniqueTargets[k] as number), jtCtx.isPie));
        }
        s.jumpTableChecks.push({
          jmpOffset: lifted.offset,
          targetBv: tgtBv,
          allowedTargetVas: allowedVas,
          declCount: s.decls.length,
          defCount: s.defs.length,
          roLemmaCount: s.rodataLemmas.length,
          pathSnapshot: s.path.slice(),
        });
        const nextStates: SymState[] = [];
        for (let k = 0; k < uniqueTargets.length; k++) {
          const targetOff = uniqueTargets[k] as number;
          const arm = cloneState(s);
          arm.path.push("(= " + tgtBv + " " + (allowedVas[k] as string) + ")");
          arm.loc = { kind: "at", offset: targetOff };
          nextStates.push(arm);
        }
        return { ok: true, next: nextStates };
      }
      case "havocReg":
      case "havocMem":
      case "havocFlags":
      case "touch":
      case "sideEffect":
        return {
          ok: false,
          code: "prove-unmodeled-insn",
          message: `unmodeled IR stmt '${stmt.kind}' in '${lifted.opName}' at 0x${lifted.offset.toString(16)}`,
        };
    }
  }
  if (insnRequiredAlign > 1) {
    for (let k = prevMemAccessCount; k < s.memAccesses.length; k++) {
      (s.memAccesses[k] as RecordedMemAccess).requiredAlign = insnRequiredAlign;
    }
  }
  return { ok: true, next: [s] };
}

type LowerCtx = {
  spec: RoutineSpec;
  entryState: SymState;
  curState: SymState;
  paramBindings: Map<string, string>;
  /** Resolved SMT entry term per parameter (handles GPRs, `minus_reg` deltas, and extended vector/stack locations). */
  paramTerms: Map<string, string>;
  /** Parameter name -> register subtracted from its bound register at entry (`len = r12 - rdi`). */
  paramDelta: Map<string, string>;
  retBindings: Map<string, string>;
  /** Result name -> parameter subtracted from its return register (`index = rdi - p`). */
  retDelta: Map<string, string>;
  /** Non-contract result expressions from `hints.ret_exprs`. */
  retExprs: Map<string, SpecExpr>;
  letTerms: Map<string, string>;
  vars: Map<string, string>;
  accTerm: string | null;
  elemTerm: string | null;
  elem2Term: string | null;
  idxTerm?: string | null;
  accSort: SpecSort | null;
  elemSort: SpecSort | null;
  foldStepIdx?: FpWitnessBoundVar | null;
  foldFnNames: Map<string, string>;
  nextQuantId: { n: number };
  termBudget: { remaining: number };
  hasInvariants?: boolean;
  exactMemUnchanged?: boolean;
  callerStackWindow?: ProveCallerStackWindow | null;
};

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
  if (s === "bool") return "Bool";
  return "(_ BitVec " + String(sortWidth(s)) + ")";
}

function exprSort(expr: SpecExpr, ctx: LowerCtx): SpecSort {
  const spec = ctx.spec;
  switch (expr.op) {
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
    case "acc": return ctx.accSort ?? "u64";
    case "elem": return ctx.elemSort ?? "u8";
    case "elem2": return ctx.elemSort ?? "u8";
    case "idx": return "u64";
    case "lit": return expr.sort;
    case "bin": return exprSort(expr.a, ctx);
    case "bitnot": return exprSort(expr.x, ctx);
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
    case "ite": return exprSort(expr.thenExpr, ctx);
    case "load": return loadExprSort(expr);
    case "fold_at": {
      for (let i = 0; i < spec.folds.length; i++) {
        const f = spec.folds[i] as SpecFold;
        if (f.name === expr.name) return f.sort;
      }
      return "u64";
    }
    case "reg":
    case "entry_reg": return expr.sort;
  }
}

type LoweredExpr = {
  term: string;
  /** SMT Bool obligation that no `udiv`/`urem` evaluated by this expression divides by zero (`"true"` when none). */
  safe: string;
};

function u64Lit(v: number): SpecExpr {
  return { op: "lit", sort: "u64", raw: String(v), value: { lo: v, hi: 0, bit64: 0 }, boolValue: false };
}

/** Copy `expr`, replacing every free occurrence of the bound variable `name`. */
function substVar(expr: SpecExpr, name: string, replacement: SpecExpr): SpecExpr {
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
    case "fp_bin":
      return { op: "fp_bin", fpOp: expr.fpOp, sort: expr.sort, rm: expr.rm, a: substVar(expr.a, name, replacement), b: substVar(expr.b, name, replacement) };
    case "fp_fma":
      return { op: "fp_fma", sort: expr.sort, rm: expr.rm, a: substVar(expr.a, name, replacement), b: substVar(expr.b, name, replacement), c: substVar(expr.c, name, replacement) };
    case "fp_un":
      return { op: "fp_un", fpOp: expr.fpOp, sort: expr.sort, rm: expr.rm, x: substVar(expr.x, name, replacement) };
    case "fp_cmp":
      return { op: "fp_cmp", cmpOp: expr.cmpOp, sort: expr.sort, a: substVar(expr.a, name, replacement), b: substVar(expr.b, name, replacement) };
    case "fp_pred":
      return { op: "fp_pred", pred: expr.pred, sort: expr.sort, x: substVar(expr.x, name, replacement) };
    case "fp_cast":
      return { op: "fp_cast", kind: expr.kind, fromSort: expr.fromSort, toSort: expr.toSort, rm: expr.rm, x: substVar(expr.x, name, replacement) };
    case "vec4f_lane":
      return { op: "vec4f_lane", x: substVar(expr.x, name, replacement), lane: expr.lane };
    case "vec2d_lane":
      return { op: "vec2d_lane", x: substVar(expr.x, name, replacement), lane: expr.lane };
    case "bin":
      return { op: "bin", binOp: expr.binOp, a: substVar(expr.a, name, replacement), b: substVar(expr.b, name, replacement) };
    case "bitnot":
      return { op: "bitnot", x: substVar(expr.x, name, replacement) };
    case "zext":
      return { op: "zext", target: expr.target, x: substVar(expr.x, name, replacement) };
    case "sext":
      return { op: "sext", target: expr.target, x: substVar(expr.x, name, replacement) };
    case "trunc":
      return { op: "trunc", target: expr.target, x: substVar(expr.x, name, replacement) };
    case "cmp":
      return { op: "cmp", cmpOp: expr.cmpOp, a: substVar(expr.a, name, replacement), b: substVar(expr.b, name, replacement) };
    case "and":
      return { op: "and", args: expr.args.map((a) => substVar(a, name, replacement)) };
    case "or":
      return { op: "or", args: expr.args.map((a) => substVar(a, name, replacement)) };
    case "not":
      return { op: "not", x: substVar(expr.x, name, replacement) };
    case "ite":
      return {
        op: "ite",
        cond: substVar(expr.cond, name, replacement),
        thenExpr: substVar(expr.thenExpr, name, replacement),
        elseExpr: substVar(expr.elseExpr, name, replacement),
      };
    case "load":
      return expr.sort !== undefined
        ? { op: "load", width: expr.width, sort: expr.sort, mem: expr.mem, ptr: expr.ptr, off: substVar(expr.off, name, replacement) }
        : { op: "load", width: expr.width, mem: expr.mem, ptr: expr.ptr, off: substVar(expr.off, name, replacement) };
    case "frame_outside":
      return {
        op: "frame_outside",
        ptr: expr.ptr,
        off: substVar(expr.off, name, replacement),
        len: substVar(expr.len, name, replacement),
      };
    case "frame_outside_many":
      return {
        op: "frame_outside_many",
        regions: expr.regions.map((r) => ({
          ptr: r.ptr,
          off: substVar(r.off, name, replacement),
          len: substVar(r.len, name, replacement),
        })),
      };
    case "fold_at":
      return { op: "fold_at", name: expr.name, index: substVar(expr.index, name, replacement) };
    case "vec_broadcast_eq":
      return { op: "vec_broadcast_eq", reg: expr.reg, value: substVar(expr.value, name, replacement) };
    case "quant": {
      // A nested quantifier that rebinds the same name shadows it.
      if (expr.varName === name) return expr;
      return {
        op: "quant",
        quant: expr.quant,
        varName: expr.varName,
        lo: substVar(expr.lo, name, replacement),
        hi: substVar(expr.hi, name, replacement),
        body: substVar(expr.body, name, replacement),
      };
    }
  }
}

/**
 * Discharge a `forall` goal as a prefix quantifier plus its constant-size remainder.
 *
 * A loop that scans a `stride`-byte block per iteration needs `forall j < hi` where the
 * predecessor state only supplies `forall j < hi - stride`. Left as one quantifier, the solver
 * has to case-split the new block at a *symbolic* index, which is the bitvector-index problem it
 * cannot do; unrolled, the remainder becomes `stride` concrete instances whose bodies are ground
 * loads at concrete offsets, and the prefix quantifier matches the assumption exactly.
 *
 * The rewrite is sound in the only direction that matters (`R` is what gets proved, and
 * `R => forall j < hi`): every `j` below `hi` is either below `hi - stride` or one of the
 * `stride` instances, and each instance is guarded by its own range check so an instance that
 * falls outside `[lo, hi)` is vacuous rather than an extra obligation.
 */
function unrollForallGoals(expr: SpecExpr, stride: number): SpecExpr {
  switch (expr.op) {
    case "quant": {
      if (expr.quant !== "forall") {
        return { op: "quant", quant: expr.quant, varName: expr.varName, lo: expr.lo, hi: expr.hi, body: expr.body };
      }
      const strideLit = u64Lit(stride);
      // `hi - stride` is only a smaller bound when `hi >= stride`; below that it wraps and the
      // prefix quantifier would demand the body over nearly the whole address space. Clamp it to
      // `lo` instead of guarding with a disjunction: a disjunctive quantifier inside the goal is
      // far harder for the solver than a quantifier with an ite bound, and the clamped form makes
      // the prefix range empty exactly when the remainder covers everything.
      const prefixHi: SpecExpr = {
        op: "ite",
        cond: { op: "cmp", cmpOp: "ule", a: strideLit, b: expr.hi },
        thenExpr: { op: "bin", binOp: "sub", a: expr.hi, b: strideLit },
        elseExpr: expr.lo,
      };
      const prefix: SpecExpr = {
        op: "quant",
        quant: "forall",
        varName: expr.varName,
        lo: expr.lo,
        hi: prefixHi,
        body: unrollForallGoals(expr.body, stride),
      };
      const parts: SpecExpr[] = [prefix];
      for (let k = 0; k < stride; k++) {
        const at: SpecExpr = {
          op: "bin",
          binOp: "sub",
          a: { op: "bin", binOp: "add", a: expr.hi, b: u64Lit(k) },
          b: u64Lit(stride),
        };
        const inRange: SpecExpr = {
          op: "and",
          args: [
            { op: "cmp", cmpOp: "ule", a: expr.lo, b: at },
            { op: "cmp", cmpOp: "ult", a: at, b: expr.hi },
          ],
        };
        parts.push({ op: "or", args: [{ op: "not", x: inRange }, substVar(expr.body, expr.varName, at)] });
      }
      return { op: "and", args: parts };
    }
    case "and":
      return { op: "and", args: expr.args.map((a) => unrollForallGoals(a, stride)) };
    case "or":
      return { op: "or", args: expr.args.map((a) => unrollForallGoals(a, stride)) };
    case "not":
      return { op: "not", x: unrollForallGoals(expr.x, stride) };
    case "ite":
      return {
        op: "ite",
        cond: unrollForallGoals(expr.cond, stride),
        thenExpr: unrollForallGoals(expr.thenExpr, stride),
        elseExpr: unrollForallGoals(expr.elseExpr, stride),
      };
    case "bin":
      return { op: "bin", binOp: expr.binOp, a: unrollForallGoals(expr.a, stride), b: unrollForallGoals(expr.b, stride) };
    case "cmp":
      return { op: "cmp", cmpOp: expr.cmpOp, a: unrollForallGoals(expr.a, stride), b: unrollForallGoals(expr.b, stride) };
    default:
      return expr;
  }
}

/**
 * Flatten `base + off` into signed terms, cancel `+base` against a `-base` term, and fold the
 * literal terms. A `load_u8(ptr, sub(X, ptr))` then becomes the address `X` instead of the
 * opaque `ptr + (X - ptr)`, which is what lets a hint instance at `(cursor - p) - stride + k`
 * match the byte the routine loaded at `cursor + k`: without the cancellation the two SMT
 * terms denote the same address but never look alike, and a quantified VC stops being decided.
 */
function linearAddress(base: string, ptrName: string, off: SpecExpr): SpecExpr | null {
  // Exactly `ptr + (T - ptr) = T`, and nothing else. Anything richer (several `-ptr` terms, a
  // literal to fold, a nested difference) is left unfolded: the rewrite must be the identity in
  // 64-bit modular arithmetic for every state, and a looser fold can change the address the SMT
  // load names.
  if (off.op !== "bin" || off.binOp !== "sub") return null;
  const rhs = off.b;
  if (rhs.op !== "param" || rhs.name !== ptrName) return null;
  if (countPtrOccurrences(off.a, ptrName) !== 0) return null;
  void base;
  return off.a;
}

/** How many times `ptrName` appears as a `param` inside an expression tree. */
function countPtrOccurrences(expr: SpecExpr, ptrName: string): number {
  switch (expr.op) {
    case "param":
      return expr.name === ptrName ? 1 : 0;
    case "and":
    case "or":
      return expr.args.reduce((n, a) => n + countPtrOccurrences(a, ptrName), 0);
    case "not":
      return countPtrOccurrences(expr.x, ptrName);
    case "ite":
      return countPtrOccurrences(expr.cond, ptrName) + countPtrOccurrences(expr.thenExpr, ptrName) + countPtrOccurrences(expr.elseExpr, ptrName);
    case "bin":
    case "cmp":
      return countPtrOccurrences(expr.a, ptrName) + countPtrOccurrences(expr.b, ptrName);
    case "bitnot":
    case "zext":
    case "sext":
    case "trunc":
      return countPtrOccurrences(expr.x, ptrName);
    case "load":
      return countPtrOccurrences(expr.off, ptrName);
    case "frame_outside":
      return countPtrOccurrences(expr.off, ptrName) + countPtrOccurrences(expr.len, ptrName);
    case "frame_outside_many":
      return expr.regions.reduce((n, r) => n + countPtrOccurrences(r.off, ptrName) + countPtrOccurrences(r.len, ptrName), 0);
    case "fold_at":
      return countPtrOccurrences(expr.index, ptrName);
    case "vec_broadcast_eq":
      return countPtrOccurrences(expr.value, ptrName);
    case "quant":
      return countPtrOccurrences(expr.lo, ptrName) + countPtrOccurrences(expr.hi, ptrName) + countPtrOccurrences(expr.body, ptrName);
    default:
      return 0;
  }
}

function andSafe(parts: readonly string[]): string {
  const nonTrivial: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i] as string;
    if (p !== "true") nonTrivial.push(p);
  }
  if (nonTrivial.length === 0) return "true";
  if (nonTrivial.length === 1) return nonTrivial[0] as string;
  return "(and " + nonTrivial.join(" ") + ")";
}

function lowerExprChecked(expr: SpecExpr, ctx: LowerCtx): LoweredExpr | null {
  if (ctx.termBudget.remaining < 0) return null;
  const out = lowerExprInner(expr, ctx);
  if (out === null) return null;
  const cost = out.term.length + (out.safe === "true" ? 0 : out.safe.length);
  if (!chargeChars(ctx.termBudget, cost)) return null;
  return out;
}

function lowerExprInner(expr: SpecExpr, ctx: LowerCtx): LoweredExpr | null {
  switch (expr.op) {
    case "param": {
      const t = ctx.paramTerms.get(expr.name);
      return t === undefined ? null : { term: t, safe: "true" };
    }
    case "result": {
      const retExpr = ctx.retExprs.get(expr.name);
      if (retExpr !== undefined) {
        return lowerExprChecked(retExpr, ctx);
      }
      const loc = ctx.retBindings.get(expr.name);
      if (loc === undefined) return null;
      if (loc === "cf") return { term: ctx.curState.cf, safe: "true" };
      if (loc === "zf") return { term: ctx.curState.zf, safe: "true" };
      if (loc === "sf") return { term: ctx.curState.sf, safe: "true" };
      if (loc === "of") return { term: ctx.curState.of, safe: "true" };
      const retExt = parseExtendedParamLoc(loc);
      if (isStackParamLoc(retExt)) {
        const sw = extendedStackLocWidth(retExt) as 1 | 4 | 8;
        const entryRsp = ctx.entryState.regs.get("rsp") as string;
        const addr = retExt.disp === 0 ? entryRsp : "(bvadd " + entryRsp + " " + bv64Int(retExt.disp) + ")";
        return { term: loadMemBytesLe(ctx.curState.mem, addr, sw), safe: "true" };
      }
      const t = readReg(ctx.curState, loc);
      if (t === null) return null;
      const minusParam = ctx.retDelta.get(expr.name);
      if (minusParam === undefined) return { term: t, safe: "true" };
      const m = ctx.paramTerms.get(minusParam);
      return m === undefined ? null : { term: "(bvsub " + t + " " + m + ")", safe: "true" };
    }
    case "var": {
      const t = ctx.vars.get(expr.name) ?? null;
      return t === null ? null : { term: t, safe: "true" };
    }
    case "let": {
      const t = ctx.letTerms.get(expr.name) ?? null;
      return t === null ? null : { term: t, safe: "true" };
    }
    case "acc":
      return ctx.accTerm === null ? null : { term: ctx.accTerm, safe: "true" };
    case "elem":
      return ctx.elemTerm === null ? null : { term: ctx.elemTerm, safe: "true" };
    case "elem2":
      return ctx.elem2Term === null ? null : { term: ctx.elem2Term, safe: "true" };
    case "idx":
      return ctx.idxTerm === undefined || ctx.idxTerm === null ? null : { term: ctx.idxTerm, safe: "true" };
    case "lit":
      return {
        term: expr.sort === "bool" ? (expr.boolValue ? "true" : "false") : u65ToSmt(expr.value, expr.sort, expr.hex128),
        safe: "true",
      };
    case "bin": {
      const a = lowerExprChecked(expr.a, ctx);
      const b = lowerExprChecked(expr.b, ctx);
      if (a === null || b === null) return null;
      const opMap: Record<string, string> = {
        add: "bvadd", sub: "bvsub", mul: "bvmul", udiv: "bvudiv", urem: "bvurem",
        sdiv: "bvsdiv", srem: "bvsrem",
        bitand: "bvand", bitor: "bvor", bitxor: "bvxor", shl: "bvshl", lshr: "bvlshr", ashr: "bvashr",
      };
      if (expr.binOp === "shl" || expr.binOp === "lshr" || expr.binOp === "ashr") {
        // Match `spec-eval` shift-count masking (`b & (width - 1)`).
        const w = sortWidth(exprSort(expr.a, ctx));
        const maskedB = "(bvand " + b.term + " " + bvLit(w - 1, w) + ")";
        return {
          term: "(" + (opMap[expr.binOp] as string) + " " + a.term + " " + maskedB + ")",
          safe: andSafe([a.safe, b.safe]),
        };
      }
      if (expr.binOp === "udiv" || expr.binOp === "urem") {
        // SMT-LIB2 `bvudiv`/`bvurem` are total at divisor 0, whereas `spec-eval` faults (`eval-div-zero`).
        // Require the divisor to be provably non-zero whenever this operation is evaluated.
        const w = sortWidth(exprSort(expr.b, ctx));
        const nonzero = "(not (= " + b.term + " " + bvLit(0, w) + "))";
        return {
          term: "(" + (opMap[expr.binOp] as string) + " " + a.term + " " + b.term + ")",
          safe: andSafe([a.safe, b.safe, nonzero]),
        };
      }
      if (expr.binOp === "sdiv" || expr.binOp === "srem") {
        // Precedent: SMT-LIB2 QF_ABV + LLVM/x86 idiv semantics (Alive2/CBMC): guard both divisor != 0 and !(a == INT_MIN && b == -1).
        const w = sortWidth(exprSort(expr.b, ctx));
        const nonzero = "(not (= " + b.term + " " + bvLit(0, w) + "))";
        const noOverflow = "(not (and (= " + a.term + " " + bvIntMin(w) + ") (= " + b.term + " " + bvAllOnes(w) + ")))";
        return {
          term: "(" + (opMap[expr.binOp] as string) + " " + a.term + " " + b.term + ")",
          safe: andSafe([a.safe, b.safe, nonzero, noOverflow]),
        };
      }
      return {
        term: "(" + (opMap[expr.binOp] as string) + " " + a.term + " " + b.term + ")",
        safe: andSafe([a.safe, b.safe]),
      };
    }
    case "bitnot": {
      const x = lowerExprChecked(expr.x, ctx);
      return x === null ? null : { term: "(bvnot " + x.term + ")", safe: x.safe };
    }
    case "zext": {
      const x = lowerExprChecked(expr.x, ctx);
      if (x === null) return null;
      const fromW = sortWidth(exprSort(expr.x, ctx));
      const toW = sortWidth(expr.target);
      return {
        term: fromW === toW ? x.term : "((_ zero_extend " + String(toW - fromW) + ") " + x.term + ")",
        safe: x.safe,
      };
    }
    case "sext": {
      const x = lowerExprChecked(expr.x, ctx);
      if (x === null) return null;
      const fromW = sortWidth(exprSort(expr.x, ctx));
      const toW = sortWidth(expr.target);
      return {
        term: fromW === toW ? x.term : "((_ sign_extend " + String(toW - fromW) + ") " + x.term + ")",
        safe: x.safe,
      };
    }
    case "trunc": {
      const x = lowerExprChecked(expr.x, ctx);
      if (x === null) return null;
      const toW = sortWidth(expr.target);
      return { term: "((_ extract " + String(toW - 1) + " 0) " + x.term + ")", safe: x.safe };
    }
    case "cmp": {
      const a = lowerExprChecked(expr.a, ctx);
      const b = lowerExprChecked(expr.b, ctx);
      if (a === null || b === null) return null;
      const safe = andSafe([a.safe, b.safe]);
      if (expr.cmpOp === "eq") return { term: "(= " + a.term + " " + b.term + ")", safe };
      if (expr.cmpOp === "ne") return { term: "(not (= " + a.term + " " + b.term + "))", safe };
      const cmpMap: Record<string, string> = {
        ult: "bvult", ule: "bvule", ugt: "bvugt", uge: "bvuge",
        slt: "bvslt", sle: "bvsle", sgt: "bvsgt", sge: "bvsge",
      };
      return { term: "(" + (cmpMap[expr.cmpOp] as string) + " " + a.term + " " + b.term + ")", safe };
    }
    case "and": {
      if (expr.args.length === 0) return { term: "true", safe: "true" };
      const parts: string[] = [];
      const safes: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerExprChecked(expr.args[i] as SpecExpr, ctx);
        if (p === null) return null;
        if (p.safe !== "true") {
          if (parts.length === 0) {
            safes.push(p.safe);
          } else {
            const guard = parts.length === 1 ? (parts[0] as string) : "(and " + parts.join(" ") + ")";
            safes.push("(=> " + guard + " " + p.safe + ")");
          }
        }
        parts.push(p.term);
      }
      return {
        term: parts.length === 1 ? (parts[0] as string) : "(and " + parts.join(" ") + ")",
        safe: andSafe(safes),
      };
    }
    case "or": {
      if (expr.args.length === 0) return { term: "false", safe: "true" };
      const parts: string[] = [];
      const safes: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerExprChecked(expr.args[i] as SpecExpr, ctx);
        if (p === null) return null;
        if (p.safe !== "true") {
          if (parts.length === 0) {
            safes.push(p.safe);
          } else {
            const prevOr = parts.length === 1 ? (parts[0] as string) : "(or " + parts.join(" ") + ")";
            safes.push("(=> (not " + prevOr + ") " + p.safe + ")");
          }
        }
        parts.push(p.term);
      }
      return {
        term: parts.length === 1 ? (parts[0] as string) : "(or " + parts.join(" ") + ")",
        safe: andSafe(safes),
      };
    }
    case "not": {
      const x = lowerExprChecked(expr.x, ctx);
      return x === null ? null : { term: "(not " + x.term + ")", safe: x.safe };
    }
    case "ite": {
      const c = lowerExprChecked(expr.cond, ctx);
      const t = lowerExprChecked(expr.thenExpr, ctx);
      const e = lowerExprChecked(expr.elseExpr, ctx);
      if (c === null || t === null || e === null) return null;
      const branchSafe = t.safe === "true" && e.safe === "true" ? "true" : "(ite " + c.term + " " + t.safe + " " + e.safe + ")";
      return {
        term: "(ite " + c.term + " " + t.term + " " + e.term + ")",
        safe: andSafe([c.safe, branchSafe]),
      };
    }
    case "load": {
      if (ctx.paramDelta.has(expr.ptr)) return null;
      const base = ctx.paramTerms.get(expr.ptr) ?? null;
      const off = lowerExprChecked(expr.off, ctx);
      if (base === null || off === null) return null;
      const mem = expr.mem === "pre" ? ctx.entryState.mem : ctx.curState.mem;
      const folded = linearAddress(base, expr.ptr, expr.off);
      let addrTerm = "(bvadd " + base + " " + off.term + ")";
      if (folded !== null) {
        const f = lowerExprChecked(folded, ctx);
        if (f !== null) addrTerm = f.term;
      }
      return { term: loadMem(mem, addrTerm, expr.width), safe: off.safe };
    }
    case "quant": {
      const lo = lowerExprChecked(expr.lo, ctx);
      const hi = lowerExprChecked(expr.hi, ctx);
      if (lo === null || hi === null) return null;
      // On vector routines (`ctx.curState.vecs !== null`), unroll finite constant-bound
      // quantifiers of length <= 64 (up to a 512-bit ZMM lane count) into pure QF_ABV so
      // Z3 bit-blasts 16B/32B/64B SIMD equality/search specs directly instead of timing out
      // in MBQI. Keep multi-LUT `exists` (e.g. 4-byte `vpshufb` Teddy LUTs) quantified so
      // `buildVpshufbLutChainedParts` can decompose them into per-lane micro-lemmas.
      const isMultiLutExists =
        expr.quant === "exists" &&
        ctx.spec.params.filter((p) => p.kind === "ptr" && p.fixedSpan === 16).length >= 2;
      if (
        !isMultiLutExists &&
        !(expr.quant === "exists" && ctx.hasInvariants === true) &&
        ctx.curState.vecs !== null &&
        expr.lo.op === "lit" &&
        expr.hi.op === "lit" &&
        expr.lo.value.bit64 === 0 &&
        expr.lo.value.hi === 0 &&
        expr.hi.value.bit64 === 0 &&
        expr.hi.value.hi === 0
      ) {
        const loN = expr.lo.value.lo >>> 0;
        const hiN = expr.hi.value.lo >>> 0;
        if (hiN >= loN && hiN - loN <= 64) {
          if (hiN === loN) {
            return { term: expr.quant === "forall" ? "true" : "false", safe: andSafe([lo.safe, hi.safe]) };
          }
          const prev = ctx.vars.get(expr.varName);
          const terms: string[] = [];
          const safes: string[] = [lo.safe, hi.safe];
          for (let k = loN; k < hiN; k++) {
            ctx.vars.set(expr.varName, bv64Int(k));
            const b = lowerExprChecked(expr.body, ctx);
            if (b === null) {
              if (prev === undefined) ctx.vars.delete(expr.varName);
              else ctx.vars.set(expr.varName, prev);
              return null;
            }
            terms.push(b.term);
            safes.push(b.safe);
          }
          if (prev === undefined) ctx.vars.delete(expr.varName);
          else ctx.vars.set(expr.varName, prev);
          const op = expr.quant === "forall" ? "and" : "or";
          const combined = terms.length === 1 ? (terms[0] as string) : "(" + op + " " + terms.join(" ") + ")";
          return { term: combined, safe: andSafe(safes) };
        }
      }
      const qv = "qv_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const prev = ctx.vars.get(expr.varName);
      ctx.vars.set(expr.varName, qv);
      const body = lowerExprChecked(expr.body, ctx);
      if (prev === undefined) ctx.vars.delete(expr.varName);
      else ctx.vars.set(expr.varName, prev);
      if (body === null) return null;
      const inRange = "(and (bvule " + lo.term + " " + qv + ") (bvult " + qv + " " + hi.term + "))";
      const bodySafe =
        body.safe === "true"
          ? "true"
          : "(forall ((" + qv + " (_ BitVec 64))) (=> " + inRange + " " + body.safe + "))";
      const safe = andSafe([lo.safe, hi.safe, bodySafe]);
      if (expr.quant === "forall") {
        return { term: "(forall ((" + qv + " (_ BitVec 64))) (=> " + inRange + " " + body.term + "))", safe };
      }
      return { term: "(exists ((" + qv + " (_ BitVec 64))) (and " + inRange + " " + body.term + "))", safe };
    }
    case "fold_at": {
      const fnName = ctx.foldFnNames.get(expr.name);
      const idx = lowerExprChecked(expr.index, ctx);
      if (fnName === undefined || idx === null) return null;
      return { term: "(" + fnName + " " + idx.term + ")", safe: idx.safe };
    }
    case "mem_unchanged_all": {
      const privBytes = ctx.spec.stackBytes + ctx.spec.redZoneBytes;
      const cw = ctx.callerStackWindow ?? null;
      const hasWritableCaller = cw !== null && cw.writable && cw.windowBytes > 0;
      if ((privBytes === 0 && !hasWritableCaller) || ctx.exactMemUnchanged === true) {
        return { term: "(= " + ctx.curState.mem + " " + ctx.entryState.mem + ")", safe: "true" };
      }
      const rsp0 = ctx.entryState.regs.get("rsp") as string;
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const outsideParts: string[] = [];
      if (privBytes > 0) {
        const lo = "(bvsub " + rsp0 + " " + bv64Int(privBytes) + ")";
        outsideParts.push("(or (bvult " + fa + " " + lo + ") (bvuge " + fa + " " + rsp0 + "))");
      }
      if (hasWritableCaller && cw !== null) {
        const cLo = cw.forbiddenPrefixBytes === 0 ? rsp0 : "(bvadd " + rsp0 + " " + bv64Int(cw.forbiddenPrefixBytes) + ")";
        const cHi = "(bvadd " + rsp0 + " " + bv64Int(cw.forbiddenPrefixBytes + cw.windowBytes) + ")";
        outsideParts.push("(or (bvult " + fa + " " + cLo + ") (bvuge " + fa + " " + cHi + "))");
      }
      const guard = outsideParts.length === 1 ? (outsideParts[0] as string) : "(and " + outsideParts.join(" ") + ")";
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> " + guard + " (= (select " + ctx.curState.mem + " " + fa + ") (select " + ctx.entryState.mem + " " + fa + "))))",
        safe: "true",
      };
    }
    case "frame_outside": {
      if (ctx.paramDelta.has(expr.ptr)) return null;
      const base = ctx.paramTerms.get(expr.ptr) ?? null;
      const off = lowerExprChecked(expr.off, ctx);
      const len = lowerExprChecked(expr.len, ctx);
      if (base === null || off === null || len === null) return null;
      const wLo = "(bvadd " + base + " " + off.term + ")";
      const wHi = "(bvadd " + wLo + " " + len.term + ")";
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const outOfBuf = "(or (bvult " + fa + " " + wLo + ") (bvuge " + fa + " " + wHi + "))";
      const privBytes = Math.max(ctx.spec.stackBytes, ctx.spec.redZoneBytes);
      let guard = outOfBuf;
      if (privBytes > 0) {
        const rsp0 = ctx.entryState.regs.get("rsp") as string;
        const stkLo = "(bvsub " + rsp0 + " " + bv64Int(privBytes) + ")";
        const outOfStk = "(or (bvult " + fa + " " + stkLo + ") (bvuge " + fa + " " + rsp0 + "))";
        guard = "(and " + outOfBuf + " " + outOfStk + ")";
      }
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> " + guard + " (= (select " + ctx.curState.mem + " " + fa + ") (select " + ctx.entryState.mem + " " + fa + "))))",
        safe: andSafe([off.safe, len.safe]),
      };
    }
    case "frame_outside_many": {
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const outsideParts: string[] = [];
      const safeParts: string[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        if (ctx.paramDelta.has(reg.ptr)) return null;
        const base = ctx.paramTerms.get(reg.ptr) ?? null;
        const off = lowerExprChecked(reg.off, ctx);
        const len = lowerExprChecked(reg.len, ctx);
        if (base === null || off === null || len === null) return null;
        const wLo = "(bvadd " + base + " " + off.term + ")";
        const wHi = "(bvadd " + wLo + " " + len.term + ")";
        outsideParts.push("(or (bvult " + fa + " " + wLo + ") (bvuge " + fa + " " + wHi + "))");
        if (off.safe !== "true") safeParts.push(off.safe);
        if (len.safe !== "true") safeParts.push(len.safe);
      }
      const privBytes = Math.max(ctx.spec.stackBytes, ctx.spec.redZoneBytes);
      if (privBytes > 0) {
        const rsp0 = ctx.entryState.regs.get("rsp") as string;
        const stkLo = "(bvsub " + rsp0 + " " + bv64Int(privBytes) + ")";
        outsideParts.push("(or (bvult " + fa + " " + stkLo + ") (bvuge " + fa + " " + rsp0 + "))");
      }
      const guard = outsideParts.length === 1 ? (outsideParts[0] as string) : "(and " + outsideParts.join(" ") + ")";
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> " + guard + " (= (select " + ctx.curState.mem + " " + fa + ") (select " + ctx.entryState.mem + " " + fa + "))))",
        safe: andSafe(safeParts),
      };
    }
    case "reg": {
      const isVecLane =
        (expr.sort === "u8" && /^(?:xmm|ymm|zmm)\d+_b\d+$/.test(expr.name)) ||
        (expr.sort === "u64" && /^(?:xmm|ymm|zmm)\d+_q\d+$/.test(expr.name));
      if (!isVecLane && !validateX64LocForSort(expr.name, expr.sort, false).ok) return null;
      const t = readReg(ctx.curState, expr.name);
      return t === null ? null : { term: t, safe: "true" };
    }
    case "entry_reg": {
      const isVecLane =
        (expr.sort === "u8" && /^(?:xmm|ymm|zmm)\d+_b\d+$/.test(expr.name)) ||
        (expr.sort === "u64" && /^(?:xmm|ymm|zmm)\d+_q\d+$/.test(expr.name));
      if (!isVecLane && !validateX64LocForSort(expr.name, expr.sort, false).ok) return null;
      const t = readReg(ctx.entryState, expr.name);
      return t === null ? null : { term: t, safe: "true" };
    }
    case "flag": {
      if (expr.name === "cf") return { term: ctx.curState.cf, safe: "true" };
      if (expr.name === "zf") return { term: ctx.curState.zf, safe: "true" };
      if (expr.name === "sf") return { term: ctx.curState.sf, safe: "true" };
      if (expr.name === "of") return { term: ctx.curState.of, safe: "true" };
      return null;
    }
    case "vec_broadcast_eq": {
      const width: IrVecWidth = expr.reg.startsWith("zmm") ? 512 : expr.reg.startsWith("ymm") ? 256 : 128;
      const vecTerm = readVecReg(ctx.curState, expr.reg, width);
      if (vecTerm === null) return null;
      const val = lowerExprChecked(expr.value, ctx);
      if (val === null) return null;
      const valSort = exprSort(expr.value, ctx);
      const byteTerm = valSort === "u8" ? val.term : "((_ extract 7 0) " + val.term + ")";
      const count = width / 8;
      const parts: string[] = [];
      for (let i = 0; i < count; i++) parts.push(byteTerm);
      return { term: "(= " + vecTerm + " " + concatMsbToLsb(parts) + ")", safe: val.safe };
    }
    case "vec_eq": {
      const width: IrVecWidth = expr.reg.startsWith("zmm") ? 512 : expr.reg.startsWith("ymm") ? 256 : 128;
      const vecTerm = readVecReg(ctx.curState, expr.reg, width);
      if (vecTerm === null) return null;
      return { term: "(= " + vecTerm + " #x" + expr.hex.toLowerCase() + ")", safe: "true" };
    }
    case "vec_lane": {
      const width: IrVecWidth = expr.reg.startsWith("zmm") ? 512 : expr.reg.startsWith("ymm") ? 256 : 128;
      const vecTerm = readVecReg(ctx.curState, expr.reg, width);
      if (vecTerm === null) return null;
      const raw = extractLane(vecTerm, expr.laneBits, expr.index);
      if (expr.laneBits === 16) return { term: "((_ zero_extend 16) " + raw + ")", safe: "true" };
      return { term: raw, safe: "true" };
    }
    case "vec_lane_sum": {
      const width: IrVecWidth = expr.reg.startsWith("zmm") ? 512 : expr.reg.startsWith("ymm") ? 256 : 128;
      const vecTerm = readVecReg(ctx.curState, expr.reg, width);
      if (vecTerm === null) return null;
      const nLanes = width / expr.laneBits;
      let sum = bv64Int(0);
      for (let i = 0; i < nLanes; i++) {
        const lane = extractLane(vecTerm, expr.laneBits, i);
        const ext = expr.laneBits === 64 ? lane : "((_ zero_extend " + String(64 - expr.laneBits) + ") " + lane + ")";
        sum = i === 0 ? ext : "(bvadd " + sum + " " + ext + ")";
      }
      return { term: sum, safe: "true" };
    }
    case "fp_bin":
    case "fp_fma":
    case "fp_un":
    case "fp_cmp":
    case "fp_pred":
    case "fp_cast": {
      const safeParts: string[] = [];
      const term = lowerFpSpecExprToSmt(
        expr,
        (c) => {
          const r = lowerExprChecked(c, ctx);
          if (r === null) return null;
          if (r.safe !== "true") safeParts.push(r.safe);
          return r.term;
        },
        (fpSort, fpTerm) => {
          const sym = "x64_spec_fpbv_" + String(ctx.curState.nextSym.n);
          ctx.curState.nextSym.n += 1;
          const boundVars: FpWitnessBoundVar[] = [];
          if (ctx.foldStepIdx !== undefined && ctx.foldStepIdx !== null) {
            boundVars.push(ctx.foldStepIdx);
          }
          for (const v of ctx.vars.values()) {
            if (v.startsWith("qv_")) {
              boundVars.push({ smtVar: v, smtSort: "(_ BitVec 64)" });
            }
          }
          const w = buildFpToBvWitness(fpSort, sym, fpTerm, boundVars);
          if (!chargeChars(ctx.termBudget, w.decl.length + w.constraint.length)) return null;
          ctx.curState.decls.push(w.decl);
          ctx.curState.path.push(w.constraint);
          return w.term;
        },
      );
      return term === null ? null : { term, safe: andSafe(safeParts) };
    }
    case "vec4f_lane": {
      const x = lowerExprChecked(expr.x, ctx);
      if (x === null) return null;
      const hi = expr.lane * 32 + 31;
      const lo = expr.lane * 32;
      return { term: "((_ extract " + String(hi) + " " + String(lo) + ") " + x.term + ")", safe: x.safe };
    }
    case "vec2d_lane": {
      const x = lowerExprChecked(expr.x, ctx);
      if (x === null) return null;
      const hi = expr.lane * 64 + 63;
      const lo = expr.lane * 64;
      return { term: "((_ extract " + String(hi) + " " + String(lo) + ") " + x.term + ")", safe: x.safe };
    }
  }
}

const ABI_RET_REGS: readonly string[] = ["rax", "rdx"];

type BindingsResult =
  | {
      ok: true;
      paramBindings: Map<string, string>;
      paramDelta: Map<string, string>;
      retBindings: Map<string, string>;
      retDelta: Map<string, string>;
      retExprs: Map<string, SpecExpr>;
    }
  | { ok: false; code: string; message: string };

/**
 * Single structural ABI register/flag binding builder:
 * - Honors contract-declared registers (`abiReg`) and explicit `hints` bindings (refusing conflicts).
 * - Never falls back past `ABI_PARAM_REGS` (6) or `ABI_RET_REGS` (2).
 * - Rejects any duplicate or overlapping canonical 64-bit architectural register across parameters
 *   or across returns (including collisions between defaults, contract regs, and hint overrides).
 */
function buildBindings(spec: RoutineSpec, hints: ProofHints | null): BindingsResult {
  const hintParamMap = new Map<string, string>();
  const hintRetMap = new Map<string, string>();
  const retExprs = new Map<string, SpecExpr>();
  /** Parameter -> register subtracted from its bound register at entry. */
  const hintParamMinus = new Map<string, string>();
  /** Result -> parameter subtracted from its return register. */
  const hintRetMinus = new Map<string, string>();
  if (hints !== null) {
    for (let i = 0; i < hints.regBindings.length; i++) {
      const rb = hints.regBindings[i] as ProofHints["regBindings"][number];
      if (hintParamMap.has(rb.param)) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `duplicate reg_binding for parameter '${rb.param}'` };
      }
      hintParamMap.set(rb.param, rb.reg);
      if (rb.minusReg !== undefined && rb.minusReg !== null) hintParamMinus.set(rb.param, rb.minusReg);
    }
    for (let i = 0; i < hints.retBindings.length; i++) {
      const rb = hints.retBindings[i] as ProofHints["retBindings"][number];
      if (hintRetMap.has(rb.result)) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `duplicate ret_binding for result '${rb.result}'` };
      }
      hintRetMap.set(rb.result, rb.loc);
      if (rb.minusParam !== undefined && rb.minusParam !== null) hintRetMinus.set(rb.result, rb.minusParam);
    }
    if (hints.retExprs !== undefined) {
      if (spec.contractId !== null) {
        return { ok: false, code: "prove-contract-reg-conflict", message: "ret_exprs is forbidden on contract-backed routines" };
      }
      for (let i = 0; i < hints.retExprs.length; i++) {
        const re = hints.retExprs[i] as NonNullable<ProofHints["retExprs"]>[number];
        const obsRes = validateRetExprObservation(re.expr);
        if (!obsRes.ok) {
          return { ok: false, code: obsRes.code, message: `ret_exprs['${re.result}']: ${obsRes.message}` };
        }
        if (hintRetMap.has(re.result) || retExprs.has(re.result)) {
          return { ok: false, code: "prove-duplicate-reg-binding", message: `duplicate return binding for result '${re.result}'` };
        }
        retExprs.set(re.result, re.expr);
      }
    }
  }

  const paramBindings = new Map<string, string>();
  const usedParamBases = new Map<string, string>();
  const usedParamStackSpans: { lo: number; hi: number; name: string }[] = [];
  let nextXmmParamIdx = 0;
  let nextGprParamIdx = 0;
  // System V AMD64 ABI §3.2.3: arguments exceeding 6 GPRs (`rdi..r9`) or 8 XMMs (`xmm0..xmm7`)
  // are passed in declaration order on the stack in 8-byte slots starting at `[rsp + 8]`
  // (leaving `[rsp + 0, rsp + 8)` strictly reserved for the return address).
  let nextStackDisp = 8;
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind === "float") {
      const hintReg = hintParamMap.get(p.name);
      const laneTag = p.sort === "vec4f" || p.sort === "vec2d" || p.sort === "v128" ? "" : p.sort === "f32" ? "_d0" : "_q0";
      let rawReg: string;
      if (p.abiReg !== undefined) {
        if (hintReg !== undefined && isStackParamLoc(parseExtendedParamLoc(hintReg))) {
          return {
            ok: false,
            code: "prove-contract-reg-conflict",
            message: `hint location '${hintReg}' conflicts with contract register '${p.abiReg}' for parameter '${p.name}'`,
          };
        }
        rawReg = p.abiReg;
      } else if (hintReg !== undefined) {
        rawReg = hintReg;
      } else if (nextXmmParamIdx < 8) {
        rawReg = "xmm" + String(nextXmmParamIdx);
        nextXmmParamIdx += 1;
      } else if (p.sort === "f32" || p.sort === "f64") {
        if (nextStackDisp > 4096) {
          return { ok: false, code: "prove-abi-overflow", message: `float param '${p.name}' exceeds 4096-byte SysV AMD64 stack argument ceiling` };
        }
        rawReg = (p.sort === "f32" ? "stack_f32:+" : "stack_f64:+") + String(nextStackDisp);
        nextStackDisp += 8;
      } else {
        return { ok: false, code: "prove-abi-overflow", message: `float param '${p.name}' exceeds 8 SysV AMD64 XMM argument registers (xmm0..xmm7)` };
      }
      const fpExt = parseExtendedParamLoc(rawReg);
      if (isStackParamLoc(fpExt)) {
        const reqSort = extendedStackLocSort(fpExt);
        if (reqSort !== p.sort) {
          return { ok: false, code: "prove-invalid-bindings", message: `float param '${p.name}': '${rawReg}' requires a ${String(reqSort)} parameter` };
        }
        const sw = extendedStackLocWidth(fpExt) as 1 | 4 | 8;
        const overlap = findOverlappingStackSpan(usedParamStackSpans, fpExt.disp, fpExt.disp + sw);
        if (overlap !== null) {
          return {
            ok: false,
            code: "prove-duplicate-reg-binding",
            message: `stack location '${rawReg}' overlaps parameter '${overlap}' and '${p.name}'`,
          };
        }
        usedParamStackSpans.push({ lo: fpExt.disp, hi: fpExt.disp + sw, name: p.name });
        usedParamBases.set(fpExt.key, p.name);
        paramBindings.set(p.name, rawReg);
        continue;
      }
      const xm = rawReg.match(/^xmm(\d+)(?:_[dq]0)?$/);
      if (xm === null || Number(xm[1]) > 15) {
        return { ok: false, code: "prove-invalid-bindings", message: `float param '${p.name}': invalid XMM register '${rawReg}'` };
      }
      const xmmBase = "xmm" + String(Number(xm[1]));
      const prev = usedParamBases.get(xmmBase);
      if (prev !== undefined) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `XMM register '${xmmBase}' bound to multiple parameters ('${prev}' and '${p.name}')` };
      }
      usedParamBases.set(xmmBase, p.name);
      paramBindings.set(p.name, xmmBase + laneTag);
      continue;
    }
    const pSort: SpecSort = p.kind === "int" ? p.sort : "u64";
    const gprSlot = nextGprParamIdx;
    nextGprParamIdx += 1;
    const hintReg = hintParamMap.get(p.name);
    let chosenReg: string;

    const extLoc = hintReg !== undefined ? parseExtendedParamLoc(hintReg) : null;
    if (p.abiReg !== undefined) {
      if (extLoc !== null) {
        return {
          ok: false,
          code: "prove-contract-reg-conflict",
          message: `hint location '${hintReg}' conflicts with contract register '${p.abiReg}' for parameter '${p.name}'`,
        };
      }
      const contractBase = canonicalX64RegBase(p.abiReg);
      if (contractBase === null) {
        return { ok: false, code: "prove-invalid-bindings", message: `unsupported contract register '${p.abiReg}' for parameter '${p.name}'` };
      }
      const expectedReg = subRegForSort(contractBase, pSort);
      if (hintReg !== undefined) {
        if (hintReg !== expectedReg) {
          return {
            ok: false,
            code: "prove-contract-reg-conflict",
            message: `hint register '${hintReg}' conflicts with contract register '${expectedReg}' (from '${p.abiReg}') for parameter '${p.name}'`,
          };
        }
        chosenReg = hintReg;
      } else {
        chosenReg = expectedReg;
      }
    } else if (hintReg !== undefined) {
      chosenReg = hintReg;
    } else if (gprSlot < ABI_PARAM_REGS.length) {
      chosenReg = subRegForSort(ABI_PARAM_REGS[gprSlot] as string, pSort);
    } else {
      if (nextStackDisp > 4096) {
        return {
          ok: false,
          code: "prove-abi-overflow",
          message: `parameter '${p.name}' at index ${String(i)} exceeds the 4096-byte System V x86-64 stack argument ceiling`,
        };
      }
      chosenReg =
        (pSort === "u8" ? "stack:+" : pSort === "u32" ? "stack_u32:+" : "stack_u64:+") + String(nextStackDisp);
      nextStackDisp += 8;
    }

    const chosenExt = parseExtendedParamLoc(chosenReg);
    if (chosenExt !== null) {
      if (chosenExt.kind === "vec_lut16") {
        if (p.kind !== "ptr" || p.fixedSpan !== 16) {
          return {
            ok: false,
            code: "prove-invalid-bindings",
            message: `parameter '${p.name}': '${chosenReg}' requires a pointer parameter with fixed_span 16`,
          };
        }
      } else if (isStackParamLoc(chosenExt)) {
        const reqSort = extendedStackLocSort(chosenExt);
        if (pSort !== reqSort) {
          return {
            ok: false,
            code: "prove-invalid-bindings",
            message: `parameter '${p.name}': '${chosenReg}' requires a ${String(reqSort)} parameter`,
          };
        }
        const sw = extendedStackLocWidth(chosenExt) as 1 | 4 | 8;
        const overlap = findOverlappingStackSpan(usedParamStackSpans, chosenExt.disp, chosenExt.disp + sw);
        if (overlap !== null) {
          return {
            ok: false,
            code: "prove-duplicate-reg-binding",
            message: `stack location '${chosenReg}' overlaps parameter '${overlap}' and '${p.name}'`,
          };
        }
        usedParamStackSpans.push({ lo: chosenExt.disp, hi: chosenExt.disp + sw, name: p.name });
      } else {
        if (p.kind !== "int" || p.sort !== "u8") {
          return {
            ok: false,
            code: "prove-invalid-bindings",
            message: `parameter '${p.name}': '${chosenReg}' requires a u8 integer parameter`,
          };
        }
      }
      const prevParam = usedParamBases.get(chosenExt.key);
      if (prevParam !== undefined) {
        return {
          ok: false,
          code: "prove-duplicate-reg-binding",
          message: `location '${chosenExt.key}' is bound to multiple parameters ('${prevParam}' and '${p.name}')`,
        };
      }
      usedParamBases.set(chosenExt.key, p.name);
      paramBindings.set(p.name, chosenReg);
    } else {
      const sortCheck = validateX64LocForSort(chosenReg, pSort, false);
      if (!sortCheck.ok) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `parameter '${p.name}': ${sortCheck.message}`,
        };
      }
      const base = canonicalX64RegBase(chosenReg) as string;
      const prevParam = usedParamBases.get(base);
      if (prevParam !== undefined) {
        return {
          ok: false,
          code: "prove-duplicate-reg-binding",
          message: `architectural register '${base}' is bound to multiple parameters ('${prevParam}' and '${p.name}')`,
        };
      }
      usedParamBases.set(base, p.name);
      paramBindings.set(p.name, chosenReg);
    }
  }

  const retBindings = new Map<string, string>();
  const usedRetLocs = new Map<string, string>();
  const usedRetStackSpans: { lo: number; hi: number; name: string }[] = [];
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    if (r.sort === "f32" || r.sort === "f64" || r.sort === "vec4f" || r.sort === "vec2d" || r.sort === "v128") {
      if (retExprs.has(r.name)) continue;
      const hintLoc = hintRetMap.get(r.name);
      const laneTag = r.sort === "vec4f" || r.sort === "vec2d" || r.sort === "v128" ? "" : r.sort === "f32" ? "_d0" : "_q0";
      const rawLoc = r.abiReg ?? hintLoc ?? "xmm0";
      const retFpExt = parseExtendedParamLoc(rawLoc);
      if (isStackParamLoc(retFpExt)) {
        const reqSort = extendedStackLocSort(retFpExt);
        if (reqSort !== r.sort) {
          return { ok: false, code: "prove-invalid-bindings", message: `float result '${r.name}': '${rawLoc}' requires a ${String(reqSort)} result` };
        }
        const sw = extendedStackLocWidth(retFpExt) as 1 | 4 | 8;
        const overlap = findOverlappingStackSpan(usedRetStackSpans, retFpExt.disp, retFpExt.disp + sw);
        if (overlap !== null) {
          return { ok: false, code: "prove-duplicate-reg-binding", message: `return stack location '${rawLoc}' overlaps results ('${overlap}' and '${r.name}')` };
        }
        usedRetStackSpans.push({ lo: retFpExt.disp, hi: retFpExt.disp + sw, name: r.name });
        usedRetLocs.set(retFpExt.key, r.name);
        retBindings.set(r.name, rawLoc);
        continue;
      }
      const xm = rawLoc.match(/^xmm(\d+)(?:_[dq]0)?$/);
      if (xm === null || Number(xm[1]) > 15) {
        return { ok: false, code: "prove-invalid-bindings", message: `float result '${r.name}': invalid XMM register '${rawLoc}'` };
      }
      const xmmBase = "xmm" + String(Number(xm[1]));
      const prev = usedRetLocs.get(xmmBase);
      if (prev !== undefined) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `XMM return register '${xmmBase}' bound to multiple results ('${prev}' and '${r.name}')` };
      }
      usedRetLocs.set(xmmBase, r.name);
      retBindings.set(r.name, xmmBase + laneTag);
      continue;
    }
    if (retExprs.has(r.name)) {
      if (r.abiReg !== undefined) {
        return {
          ok: false,
          code: "prove-contract-reg-conflict",
          message: `ret_exprs['${r.name}'] conflicts with contract register '${r.abiReg}'`,
        };
      }
      continue;
    }
    const hintLoc = hintRetMap.get(r.name);
    let chosenLoc: string;

    if (r.abiReg !== undefined) {
      const contractBase = canonicalX64RegBase(r.abiReg);
      if (contractBase === null) {
        return { ok: false, code: "prove-invalid-bindings", message: `unsupported contract return register '${r.abiReg}' for result '${r.name}'` };
      }
      const expectedLoc = subRegForSort(contractBase, r.sort);
      if (hintLoc !== undefined) {
        if (hintLoc !== expectedLoc) {
          return {
            ok: false,
            code: "prove-contract-reg-conflict",
            message: `hint return location '${hintLoc}' conflicts with contract register '${expectedLoc}' (from '${r.abiReg}') for result '${r.name}'`,
          };
        }
        chosenLoc = hintLoc;
      } else {
        chosenLoc = expectedLoc;
      }
    } else if (hintLoc !== undefined) {
      chosenLoc = hintLoc;
    } else if (r.sort === "bool") {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `bool result '${r.name}' requires an explicit flag ret_binding (cf, zf, sf, of)`,
      };
    } else if (i < ABI_RET_REGS.length) {
      chosenLoc = subRegForSort(ABI_RET_REGS[i] as string, r.sort);
    } else {
      return {
        ok: false,
        code: "prove-abi-overflow",
        message: `result '${r.name}' at index ${String(i)} exceeds the ${String(ABI_RET_REGS.length)} System V x86-64 return registers and has no explicit return binding`,
      };
    }

    const retExt = parseExtendedParamLoc(chosenLoc);
    const reqRetStackSort = isStackParamLoc(retExt) ? extendedStackLocSort(retExt) : null;
    const retSortCheck =
      reqRetStackSort !== null && retExt !== null
        ? r.sort === reqRetStackSort
          ? { ok: true as const, key: retExt.key }
          : { ok: false as const, message: `'${chosenLoc}' requires a ${reqRetStackSort} result` }
        : validateX64LocForSort(chosenLoc, r.sort, true);
    if (!retSortCheck.ok) {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `result '${r.name}': ${retSortCheck.message}`,
      };
    }
    if (isStackParamLoc(retExt)) {
      const sw = extendedStackLocWidth(retExt) as 1 | 4 | 8;
      const overlap = findOverlappingStackSpan(usedRetStackSpans, retExt.disp, retExt.disp + sw);
      if (overlap !== null) {
        return {
          ok: false,
          code: "prove-duplicate-reg-binding",
          message: `return stack location '${chosenLoc}' overlaps results ('${overlap}' and '${r.name}')`,
        };
      }
      usedRetStackSpans.push({ lo: retExt.disp, hi: retExt.disp + sw, name: r.name });
    }
    const locKey = retSortCheck.key;
    const prevRet = usedRetLocs.get(locKey);
    if (prevRet !== undefined) {
      return {
        ok: false,
        code: "prove-duplicate-reg-binding",
        message: `return location '${chosenLoc}' is bound to multiple results ('${prevRet}' and '${r.name}')`,
      };
    }
    usedRetLocs.set(locKey, r.name);
    retBindings.set(r.name, chosenLoc);
  }

  // `len = r12 - rdi` / `index = rdi - p`: a delta is a 64-bit offset, so it needs a u64
  // parameter or result, and its subtrahend must be a plain register binding.
  const deltaEdges = new Map<string, string>();
  for (const [paramName, minusReg] of hintParamMinus) {
    const sp = findParam(spec, paramName);
    if (sp === null) {
      return { ok: false, code: "prove-binding-error", message: `delta reg_binding names unknown parameter '${paramName}'` };
    }
    if (sp.kind !== "int" || sp.sort !== "u64") {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `parameter '${paramName}': a 'minus_reg' binding needs a u64 integer parameter`,
      };
    }
    if (sp.abiReg !== undefined) {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `parameter '${paramName}': a 'minus_reg' binding cannot be combined with contract register '${sp.abiReg}'`,
      };
    }
    const reg = paramBindings.get(paramName);
    if (reg === undefined) {
      return { ok: false, code: "prove-binding-error", message: `no register binding for '${paramName}'` };
    }
    const regBase = canonicalX64RegBase(reg);
    const minusCheck = validateX64LocForSort(minusReg, "u64", false);
    const minusBase = canonicalX64RegBase(minusReg);
    if (!minusCheck.ok || regBase === null || minusBase === null || regBase === minusBase) {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `parameter '${paramName}': 'minus_reg' '${minusReg}' must be a distinct 64-bit architectural register`,
      };
    }
    deltaEdges.set(regBase, minusBase);
  }
  const cycleReg = findDeltaRegCycle(deltaEdges);
  if (cycleReg !== null) {
    return {
      ok: false,
      code: "prove-invalid-bindings",
      message: `cyclic 'minus_reg' delta bindings involving register '${cycleReg}'`,
    };
  }
  for (const [resultName, minusParam] of hintRetMinus) {
    const sr = findResult(spec, resultName);
    if (sr === null) {
      return { ok: false, code: "prove-binding-error", message: `delta ret_binding names unknown result '${resultName}'` };
    }
    if (sr.abiReg !== undefined) {
      // The contract pins this result's register. A difference there would redefine the value the
      // ABI declares, so refuse it here as well as in the hints parser: a programmatic caller
      // that builds ProofHints directly must not be able to obtain a proof contradicting the ABI.
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `result '${resultName}': a 'minus_param' binding cannot be applied to a result the contract pins to '${sr.abiReg}'`,
      };
    }
    if (sr.sort !== "u64") {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `result '${resultName}': a 'minus_param' binding needs a u64 result`,
      };
    }
    const sp = findParam(spec, minusParam);
    if (sp === null) {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `result '${resultName}': 'minus_param' names unknown parameter '${minusParam}'`,
      };
    }
    if (hintParamMinus.has(minusParam)) {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `result '${resultName}': 'minus_param' '${minusParam}' must itself be a plain register binding`,
      };
    }
    if (sp.kind === "int" && sp.sort !== "u64") {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `result '${resultName}': 'minus_param' '${minusParam}' must be a u64 or pointer parameter`,
      };
    }
  }

  return { ok: true, paramBindings, paramDelta: hintParamMinus, retBindings, retDelta: hintRetMinus, retExprs };
}

/**
 * Resolves the exact parameter and return register/stack bindings that `emitX64ProofVcs`
 * uses for `(spec, hints)` so native receipts can seal and verify them against ABI mismatches.
 */
export function resolveX64Bindings(
  spec: RoutineSpec,
  hints: ProofHints | null,
): {
  reg_bindings: { param: string; reg: string; minus_reg?: string }[];
  ret_bindings: { result: string; loc: string; minus_param?: string }[];
} | null {
  const b = buildBindings(spec, hints);
  if (!b.ok) return null;
  const regBindings: { param: string; reg: string; minus_reg?: string }[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const reg = b.paramBindings.get(p.name);
    if (reg === undefined) continue;
    const minus = b.paramDelta.get(p.name);
    regBindings.push(minus !== undefined ? { param: p.name, reg, minus_reg: minus } : { param: p.name, reg });
  }
  const retBindings: { result: string; loc: string; minus_param?: string }[] = [];
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    const loc = b.retBindings.get(r.name);
    if (loc === undefined) continue;
    const minus = b.retDelta.get(r.name);
    retBindings.push(minus !== undefined ? { result: r.name, loc, minus_param: minus } : { result: r.name, loc });
  }
  return { reg_bindings: regBindings, ret_bindings: retBindings };
}

function x64StaticSuccs(
  off: number,
  liftedMap: Map<number, LiftedInsn>,
  codeLen: number,
  fragmentExitSet: ReadonlySet<number> | null,
  jtCtx: X64SmtJumpTableCtx | null,
): number[] {
  const ins = liftedMap.get(off);
  if (ins === undefined) return [];
  const succs: number[] = [];
  let isTerm = false;
  for (let i = 0; i < ins.stmts.length; i++) {
    const stmt = ins.stmts[i] as IrStmt;
    if (stmt.kind === "ret") {
      isTerm = true;
    } else if (stmt.kind === "branch") {
      isTerm = true;
      if (fragmentExitSet === null || !fragmentExitSet.has(stmt.target)) {
        succs.push(stmt.target);
      }
    } else if (stmt.kind === "jcc") {
      isTerm = true;
      if (fragmentExitSet === null || !fragmentExitSet.has(stmt.target)) {
        succs.push(stmt.target);
      }
      if (fragmentExitSet === null || !fragmentExitSet.has(stmt.fallthrough)) {
        succs.push(stmt.fallthrough);
      }
    } else if (stmt.kind === "branchIndirect") {
      isTerm = true;
      const tbl = jtCtx?.tablesByJmpOffset.get(off);
      if (tbl !== undefined) {
        const seen = new Set<number>();
        for (let k = 0; k < tbl.targetOffsets.length; k++) {
          const tg = tbl.targetOffsets[k] as number;
          if (!seen.has(tg)) {
            seen.add(tg);
            succs.push(tg);
          }
        }
      }
    } else if (stmt.kind === "call" && fragmentExitSet !== null && fragmentExitSet.has(stmt.target)) {
      isTerm = true;
    }
  }
  if (!isTerm) {
    const nextOff = ins.offset + ins.length;
    if (!(nextOff === codeLen && fragmentExitSet !== null && fragmentExitSet.has(codeLen))) {
      succs.push(nextOff);
    }
  }
  return succs;
}

function mergeX64StateGroup(
  states: readonly SymState[],
  witnessSink: X64MergedBranchWitness[],
): { ok: true; state: SymState } | { ok: false; code: string; message: string } {
  if (states.length === 1) return { ok: true, state: states[0] as SymState };
  const k = states.length;
  const first = states[0] as SymState;
  const paths: (readonly string[])[] = [];
  for (let i = 0; i < k; i++) paths.push((states[i] as SymState).path);
  const commonPathLen = commonStringPrefixLen(paths);
  const commonPath = first.path.slice(0, commonPathLen);

  // Deduplicated union of SSA decls, pure definitions, and unconditional rodata lemmas.
  const declSet = new Set<string>();
  const mergedDecls: string[] = [];
  const defSet = new Set<string>();
  const mergedDefs: string[] = [];
  const roSet = new Set<string>();
  const mergedRo: string[] = [];
  for (let i = 0; i < k; i++) {
    const s = states[i] as SymState;
    for (let j = 0; j < s.decls.length; j++) {
      const d = s.decls[j] as string;
      if (!declSet.has(d)) {
        declSet.add(d);
        mergedDecls.push(d);
      }
    }
    for (let j = 0; j < s.defs.length; j++) {
      const d = s.defs[j] as string;
      if (!defSet.has(d)) {
        defSet.add(d);
        mergedDefs.push(d);
      }
    }
    for (let j = 0; j < s.rodataLemmas.length; j++) {
      const l = s.rodataLemmas[j] as string;
      if (!roSet.has(l)) {
        roSet.add(l);
        mergedRo.push(l);
      }
    }
  }

  const merged = cloneState(first);
  merged.decls = mergedDecls;
  merged.defs = mergedDefs;
  merged.rodataLemmas = mergedRo;
  merged.path = commonPath.slice();

  // Bind each incoming branch's remainder guard `g_i` and construct the exact merged path.
  const guards: string[] = [];
  const rems: (readonly string[])[] = [];
  let anyEmptyRem = false;
  for (let i = 0; i < k; i++) {
    const rem = (states[i] as SymState).path.slice(commonPathLen);
    rems.push(rem);
    if (rem.length === 0) {
      anyEmptyRem = true;
      guards.push("true");
    } else if (rem.length === 1) {
      guards.push(bindBool(merged, rem[0] as string));
    } else {
      guards.push(bindBool(merged, "(and " + rem.join(" ") + ")"));
    }
  }
  if (!anyEmptyRem) {
    if (k === 2 && isTrivialTwoWayTautology(rems[0] as readonly string[], rems[1] as readonly string[])) {
      // `c ∨ ¬c` simplifies to `true`; keep `commonPath` unchanged.
    } else {
      merged.path.push(bindBool(merged, "(or " + guards.join(" ") + ")"));
    }
  }

  // Merge GPRs, vector regs, opmask regs, memory array, and flags using SSA `ite` bindings.
  for (let r = 0; r < REG64_LIST.length; r++) {
    const reg = REG64_LIST[r] as string;
    const vals: string[] = [];
    for (let i = 0; i < k; i++) vals.push((states[i] as SymState).regs.get(reg) as string);
    const iteRes = buildCompactIteFromGuards(guards, vals);
    merged.regs.set(reg, iteRes.allSame ? iteRes.value : bindBv(merged, 64, iteRes.expr));
  }
  if (merged.vecs !== null) {
    const list = merged.vecBits === 512 ? VEC_REG_LIST_32 : VEC_REG_LIST;
    for (let v = 0; v < list.length; v++) {
      const vr = list[v] as string;
      const vals: string[] = [];
      for (let i = 0; i < k; i++) vals.push(((states[i] as SymState).vecs as Map<string, string>).get(vr) as string);
      const iteRes = buildCompactIteFromGuards(guards, vals);
      merged.vecs.set(vr, iteRes.allSame ? iteRes.value : bindBv(merged, merged.vecBits, iteRes.expr));
    }
  }
  if (merged.kregs !== null) {
    for (let ki = 0; ki < merged.kregs.length; ki++) {
      const vals: string[] = [];
      for (let i = 0; i < k; i++) vals.push(((states[i] as SymState).kregs as string[])[ki] as string);
      const iteRes = buildCompactIteFromGuards(guards, vals);
      merged.kregs[ki] = iteRes.allSame ? iteRes.value : bindBv(merged, 64, iteRes.expr);
    }
  }
  {
    const memVals: string[] = [];
    for (let i = 0; i < k; i++) memVals.push((states[i] as SymState).mem);
    const iteRes = buildCompactIteFromGuards(guards, memVals);
    if (iteRes.allSame) {
      merged.mem = iteRes.value;
    } else {
      let hoistedMem: string | null = null;
      if (k === 2) {
        const defMap = new Map<string, string>();
        for (let di = 0; di < merged.defs.length; di++) {
          const d = merged.defs[di] as string;
          if (!d.startsWith("(= tm_") || !d.endsWith(")")) continue;
          const sp = d.indexOf(" ", 3);
          if (sp > 3) defMap.set(d.slice(3, sp), d.slice(sp + 1, d.length - 1));
        }
        const hoisted = tryHoistGuardedMemStore(
          guards[0] as string,
          memVals[0] as string,
          memVals[1] as string,
          (sym) => defMap.get(sym),
          (expr) => bindMem(merged, expr),
        );
        if (hoisted.matched) hoistedMem = hoisted.mem;
      }
      merged.mem = hoistedMem !== null ? hoistedMem : bindMem(merged, iteRes.expr);
    }
  }
  const mergeFlag = (pick: (s: SymState) => string): string => {
    const vals: string[] = [];
    for (let i = 0; i < k; i++) vals.push(pick(states[i] as SymState));
    const iteRes = buildCompactIteFromGuards(guards, vals);
    return iteRes.allSame ? iteRes.value : bindBool(merged, iteRes.expr);
  };
  merged.cf = mergeFlag((s) => s.cf);
  merged.zf = mergeFlag((s) => s.zf);
  merged.sf = mergeFlag((s) => s.sf);
  merged.of = mergeFlag((s) => s.of);

  // Guard branch-specific safety obligations (div-by-zero, overflow, rsp underflow) by `g_i`.
  const obLists: (readonly string[])[] = [];
  for (let i = 0; i < k; i++) obLists.push((states[i] as SymState).safetyObligations);
  const commonObLen = commonStringPrefixLen(obLists);
  merged.safetyObligations = first.safetyObligations.slice(0, commonObLen);
  for (let i = 0; i < k; i++) {
    const tail = (states[i] as SymState).safetyObligations.slice(commonObLen);
    if (tail.length === 0) continue;
    const conj = tail.length === 1 ? (tail[0] as string) : "(and " + tail.join(" ") + ")";
    const g = guards[i] as string;
    const guarded = g === "true" ? conj : "(=> " + g + " " + conj + ")";
    merged.safetyObligations.push(guarded);
    chargeChars(merged.termBudget, guarded.length);
  }

  // Merge recorded memory accesses, jump-table checks, and arm-prefix queries with updated decl/def counts.
  const declEnd = merged.decls.length;
  const defEnd = merged.defs.length;
  const roEnd = merged.rodataLemmas.length;

  const memLists: (readonly RecordedMemAccess[])[] = [];
  for (let i = 0; i < k; i++) memLists.push((states[i] as SymState).memAccesses);
  const commonMemLen = commonRefPrefixLen(memLists);
  merged.memAccesses = first.memAccesses.slice(0, commonMemLen);
  const seenMemAcc = new Set<RecordedMemAccess>(merged.memAccesses);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as SymState).memAccesses;
    for (let j = commonMemLen; j < arr.length; j++) {
      const acc = arr[j] as RecordedMemAccess;
      if (seenMemAcc.has(acc)) continue;
      seenMemAcc.add(acc);
      merged.memAccesses.push({ ...acc, declCount: declEnd, defCount: defEnd });
    }
  }

  const jtLists: (readonly RecordedX64JumpTableCheck[])[] = [];
  for (let i = 0; i < k; i++) jtLists.push((states[i] as SymState).jumpTableChecks);
  const commonJtLen = commonRefPrefixLen(jtLists);
  merged.jumpTableChecks = first.jumpTableChecks.slice(0, commonJtLen);
  const seenJt = new Set<RecordedX64JumpTableCheck>(merged.jumpTableChecks);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as SymState).jumpTableChecks;
    for (let j = commonJtLen; j < arr.length; j++) {
      const jc = arr[j] as RecordedX64JumpTableCheck;
      if (seenJt.has(jc)) continue;
      seenJt.add(jc);
      merged.jumpTableChecks.push({ ...jc, declCount: declEnd, defCount: defEnd, roLemmaCount: roEnd });
    }
  }

  const apLists: (readonly RecordedArmPrefix[])[] = [];
  for (let i = 0; i < k; i++) apLists.push((states[i] as SymState).exactArmPrefixes);
  const commonApLen = commonRefPrefixLen(apLists);
  merged.exactArmPrefixes = first.exactArmPrefixes.slice(0, commonApLen);
  const seenAp = new Set<RecordedArmPrefix>(merged.exactArmPrefixes);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as SymState).exactArmPrefixes;
    for (let j = commonApLen; j < arr.length; j++) {
      const ap = arr[j] as RecordedArmPrefix;
      if (seenAp.has(ap)) continue;
      seenAp.add(ap);
      merged.exactArmPrefixes.push({ ...ap, declCount: declEnd, defCount: defEnd });
    }
  }

  // Sound path coverage: keep only common-prefix insns/arms on the merged spine, and record
  // each incoming branch's exact formula, body insns, and branch arms as its own witness query.
  const insnLists: (readonly number[])[] = [];
  const armLists: (readonly ProofPathArm[])[] = [];
  for (let i = 0; i < k; i++) {
    insnLists.push((states[i] as SymState).exactInsns);
    armLists.push((states[i] as SymState).exactArms);
  }
  const commonInsnsLen = commonRefPrefixLen(insnLists);
  const commonArmsLen = commonRefPrefixLen(armLists);
  merged.exactInsns = first.exactInsns.slice(0, commonInsnsLen);
  merged.exactArms = first.exactArms.slice(0, commonArmsLen);
  for (let i = 0; i < k; i++) {
    const s = states[i] as SymState;
    const bInsns = s.exactInsns.slice(commonInsnsLen);
    const bArms = s.exactArms.slice(commonArmsLen);
    if (!s.overApproximated && (bInsns.length > 0 || bArms.length > 0)) {
      witnessSink.push({
        insns: bInsns,
        arms: bArms,
        decls: s.decls.slice(),
        defs: s.defs.slice(),
        rodataLemmas: s.rodataLemmas.slice(),
        path: s.path.slice(),
      });
    } else if (s.overApproximated) {
      for (let ai = 0; ai < bArms.length; ai++) merged.approxArms.push(bArms[ai]!);
      for (let ai = 0; ai < s.approxArms.length; ai++) merged.approxArms.push(s.approxArms[ai]!);
    }
  }

  if (merged.termBudget.remaining < 0) {
    return {
      ok: false,
      code: "prove-term-budget",
      message: `symbolic term size exceeded budget during CFG join-point merge`,
    };
  }
  return { ok: true, state: merged };
}

function mergeX64Bucket(
  states: readonly SymState[],
  witnessSink: X64MergedBranchWitness[],
): { ok: true; merged: SymState[] } | { ok: false; code: string; message: string } {
  if (states.length <= 1) return { ok: true, merged: states.slice() };
  const byKey = new Map<string, SymState[]>();
  const keyOrder: string[] = [];
  for (let i = 0; i < states.length; i++) {
    const s = states[i] as SymState;
    const exitKey = s.loc.kind === "returned" ? (s.loc.exitedViaCall === true ? "call" : "ret") : "at";
    const key = s.overApproximated
      ? "approx:" + String(i)
      : exitKey + ":" + String(s.vecBits) + ":" + (s.vecs !== null ? "1" : "0") + ":" + (s.kregs !== null ? "1" : "0") + ":" + (s.fpRoundingMode ?? "");
    let grp = byKey.get(key);
    if (grp === undefined) {
      grp = [s];
      byKey.set(key, grp);
      keyOrder.push(key);
    } else {
      grp.push(s);
    }
  }
  const out: SymState[] = [];
  for (let i = 0; i < keyOrder.length; i++) {
    const grp = byKey.get(keyOrder[i] as string) as SymState[];
    const res = mergeX64StateGroup(grp, witnessSink);
    if (!res.ok) return res;
    out.push(res.state);
  }
  return { ok: true, merged: out };
}

function runAcyclic(
  liftedMap: Map<number, LiftedInsn>,
  codeLen: number,
  start: SymState,
  stopOffsets: Set<number>,
  reqAlignByOffset: ReadonlyMap<number, number> | null = null,
  fragmentExitSet: ReadonlySet<number> | null = null,
  calleeCtx: CalleeExecCtx | null = null,
  jtCtx: X64SmtJumpTableCtx | null = null,
  decodedByOffset: ReadonlyMap<number, DecodedInsn> | null = null,
):
  | {
      ok: true;
      exits: SymState[];
      preCalls: PreCallObligation[];
      unconditionalInsns: number[];
      mergedBranchWitnesses: X64MergedBranchWitness[];
    }
  | { ok: false; code: string; message: string } {
  const preCalls: PreCallObligation[] = [];
  const unconditionalInsns: number[] = [];
  const mergedBranchWitnesses: X64MergedBranchWitness[] = [];
  const activeCalleeCtx: CalleeExecCtx | null = calleeCtx !== null ? { ...calleeCtx, preCallSink: preCalls } : null;

  // Veritesting-style selective SSA CFG join-point `ite` merging: when the reachable
  // subgraph is an acyclic DAG whose static path count exceeds `MAX_PATH_STATES`, execute
  // in topological order and merge states arriving at the same CFG join point or exit sink.
  if (start.loc.kind === "at") {
    const dag = analyzeAcyclicCfg(
      start.loc.offset,
      (off) => x64StaticSuccs(off, liftedMap, codeLen, fragmentExitSet, jtCtx),
      (off) => stopOffsets.has(off) || (off === codeLen && fragmentExitSet !== null && fragmentExitSet.has(codeLen)),
      MAX_PATH_STATES,
    );
    if (dag.isDag && dag.pathCount > MAX_PATH_STATES) {
      const rankOf = dag.topoRank;
      const buckets = new Map<number, { states: SymState[]; maxSteps: number }>();
      const stopBuckets = new Map<number, SymState[]>();
      const returnedBucket: SymState[] = [];
      buckets.set(start.loc.offset, { states: [start], maxSteps: 0 });
      let queuedStates = 1;

      while (buckets.size > 0) {
        let bestOff = -1;
        let bestRank = Number.POSITIVE_INFINITY;
        for (const off of buckets.keys()) {
          const r = rankOf.get(off) ?? Number.POSITIVE_INFINITY;
          if (r < bestRank) {
            bestRank = r;
            bestOff = off;
          }
        }
        const entry = buckets.get(bestOff) as { states: SymState[]; maxSteps: number };
        buckets.delete(bestOff);
        queuedStates -= entry.states.length;

        const mergedRes = mergeX64Bucket(entry.states, mergedBranchWitnesses);
        if (!mergedRes.ok) return mergedRes;
        const activeList = mergedRes.merged;

        for (let ai = 0; ai < activeList.length; ai++) {
          const st = activeList[ai] as SymState;
          const off = bestOff;
          if (off === codeLen && fragmentExitSet !== null && fragmentExitSet.has(codeLen)) {
            const done = cloneState(st);
            done.loc = { kind: "returned" };
            returnedBucket.push(done);
            continue;
          }
          if (off < 0 || off >= codeLen) {
            return {
              ok: false,
              code: "prove-invalid-target",
              message: `execution target ${String(off)} is outside routine slice [0, ${String(codeLen)})`,
            };
          }
          if (entry.maxSteps >= MAX_ACYCLIC_STEPS) {
            return {
              ok: false,
              code: "prove-step-limit",
              message: `acyclic symbolic execution exceeded ${String(MAX_ACYCLIC_STEPS)} steps near offset 0x${off.toString(16)} (add an intermediate cutpoint in proof.json)`,
            };
          }
          const lifted = liftedMap.get(off);
          if (lifted === undefined) {
            return {
              ok: false,
              code: "prove-invalid-target",
              message: `branch target 0x${off.toString(16)} does not land on a decoded instruction`,
            };
          }
          if (!st.overApproximated) {
            st.exactInsns.push(off);
            if (st.path.length === 0) unconditionalInsns.push(off);
          }
          const stepped = stepIrInsn(st, lifted, codeLen, reqAlignByOffset, fragmentExitSet, activeCalleeCtx, jtCtx, decodedByOffset);
          if (!stepped.ok) return stepped;
          if (st.termBudget.remaining < 0) {
            return {
              ok: false,
              code: "prove-term-budget",
              message: `symbolic term size exceeded budget near offset 0x${off.toString(16)}`,
            };
          }
          const nextSteps = entry.maxSteps + 1;
          for (let i = 0; i < stepped.next.length; i++) {
            const ns = stepped.next[i] as SymState;
            if (ns.loc.kind === "returned") {
              returnedBucket.push(ns);
              continue;
            }
            const nextOff = ns.loc.offset;
            if (nextOff === codeLen && fragmentExitSet !== null && fragmentExitSet.has(codeLen)) {
              const done = cloneState(ns);
              done.loc = { kind: "returned" };
              returnedBucket.push(done);
              continue;
            }
            if (nextOff < 0 || nextOff >= codeLen) {
              return {
                ok: false,
                code: "prove-invalid-target",
                message: `execution target ${String(nextOff)} is outside routine slice [0, ${String(codeLen)})`,
              };
            }
            if (stopOffsets.has(nextOff)) {
              if (!ns.overApproximated) {
                ns.exactInsns.push(nextOff);
                if (ns.path.length === 0) unconditionalInsns.push(nextOff);
              }
              let sb = stopBuckets.get(nextOff);
              if (sb === undefined) {
                sb = [ns];
                stopBuckets.set(nextOff, sb);
              } else {
                sb.push(ns);
              }
              continue;
            }
            let b = buckets.get(nextOff);
            if (b === undefined) {
              b = { states: [ns], maxSteps: nextSteps };
              buckets.set(nextOff, b);
            } else {
              b.states.push(ns);
              if (nextSteps > b.maxSteps) b.maxSteps = nextSteps;
            }
            queuedStates += 1;
            if (queuedStates > MAX_MERGED_FRONTIER_STATES) {
              return {
                ok: false,
                code: "prove-path-limit",
                message: `merged symbolic frontier exceeded ${String(MAX_MERGED_FRONTIER_STATES)} states (add cutpoint hints in proof.json)`,
              };
            }
          }
        }
      }

      const exits: SymState[] = [];
      if (returnedBucket.length > 0) {
        const retMerged = mergeX64Bucket(returnedBucket, mergedBranchWitnesses);
        if (!retMerged.ok) return retMerged;
        for (let i = 0; i < retMerged.merged.length; i++) exits.push(retMerged.merged[i] as SymState);
      }
      for (const [, sb] of stopBuckets.entries()) {
        const stopMerged = mergeX64Bucket(sb, mergedBranchWitnesses);
        if (!stopMerged.ok) return stopMerged;
        for (let i = 0; i < stopMerged.merged.length; i++) exits.push(stopMerged.merged[i] as SymState);
      }
      return { ok: true, exits, preCalls, unconditionalInsns, mergedBranchWitnesses };
    }
  }

  const work: { st: SymState; steps: number; seen: Set<number> }[] = [{ st: start, steps: 0, seen: new Set<number>() }];
  const exits: SymState[] = [];
  while (work.length > 0) {
    const item = work.pop() as { st: SymState; steps: number; seen: Set<number> };
    const st = item.st;
    if (st.loc.kind === "returned") {
      exits.push(st);
      continue;
    }
    const off = st.loc.offset;
    if (off === codeLen && fragmentExitSet !== null && fragmentExitSet.has(codeLen)) {
      const done = cloneState(st);
      done.loc = { kind: "returned" };
      exits.push(done);
      continue;
    }
    if (off < 0 || off >= codeLen) {
      return {
        ok: false,
        code: "prove-invalid-target",
        message: `execution target ${String(off)} is outside routine slice [0, ${String(codeLen)})`,
      };
    }
    if (item.steps > 0 && stopOffsets.has(off)) {
      if (!st.overApproximated) {
        st.exactInsns.push(off);
        if (st.path.length === 0) unconditionalInsns.push(off);
      }
      exits.push(st);
      continue;
    }
    if (item.seen.has(off)) {
      return {
        ok: false,
        code: "prove-missing-invariant",
        message: `cycle reached offset 0x${off.toString(16)} with no loop invariant in proof.json`,
      };
    }
    if (item.steps >= MAX_ACYCLIC_STEPS) {
      return {
        ok: false,
        code: "prove-step-limit",
        message: `acyclic symbolic execution exceeded ${String(MAX_ACYCLIC_STEPS)} steps near offset 0x${off.toString(16)} (add an intermediate cutpoint in proof.json)`,
      };
    }
    const lifted = liftedMap.get(off);
    if (lifted === undefined) {
      return {
        ok: false,
        code: "prove-invalid-target",
        message: `branch target 0x${off.toString(16)} does not land on a decoded instruction`,
      };
    }
    if (!st.overApproximated) {
      st.exactInsns.push(off);
      if (st.path.length === 0) unconditionalInsns.push(off);
    }
    const nextSeen = new Set<number>(item.seen);
    nextSeen.add(off);
    const stepped = stepIrInsn(st, lifted, codeLen, reqAlignByOffset, fragmentExitSet, activeCalleeCtx, jtCtx, decodedByOffset);
    if (!stepped.ok) return stepped;
    if (st.termBudget.remaining < 0) {
      return {
        ok: false,
        code: "prove-term-budget",
        message: `symbolic term size exceeded ${String(MAX_TERM_CHARS)} chars near offset 0x${off.toString(16)}`,
      };
    }
    for (let i = 0; i < stepped.next.length; i++) {
      work.push({ st: stepped.next[i] as SymState, steps: item.steps + 1, seen: nextSeen });
      if (work.length + exits.length > MAX_PATH_STATES) {
        return {
          ok: false,
          code: "prove-path-limit",
          message: `symbolic path count exceeded ${String(MAX_PATH_STATES)} (add cutpoint hints in proof.json)`,
        };
      }
    }
  }
  return { ok: true, exits, preCalls, unconditionalInsns, mergedBranchWitnesses };
}

function makeVc(name: string, kind: SmtVcKind, lines: string[], qfPartsLines?: string[][], exactConjunctSplit?: boolean): SmtVc | null {
  const smt2 = lines.join("\n") + "\n";
  if (smt2.length > MAX_VC_CHARS) return null;
  let qfSmt2: string | undefined = undefined;
  let qfParts: string[] | undefined = undefined;
  if (qfPartsLines !== undefined && qfPartsLines.length > 0) {
    const built: string[] = [];
    let okAll = true;
    for (let i = 0; i < qfPartsLines.length; i++) {
      const q = (qfPartsLines[i] as string[]).join("\n") + "\n";
      if (q.length > MAX_VC_CHARS) {
        okAll = false;
        break;
      }
      built.push(q);
    }
    if (okAll && built.length === 1) {
      qfSmt2 = built[0];
    } else if (okAll && built.length > 1) {
      qfParts = built;
    }
  }
  return { name, kind, smt2, qfSmt2, qfParts, exactConjunctSplit: exactConjunctSplit === true && qfParts !== undefined ? true : undefined, sha256: sha256Text(smt2) };
}

type FoldAxiomInfo = {
  fnName: string;
  stepIdx: string;
  baseAssert: string;
  stepBody: string;
};

function findMatchingParenSmt(s: string, openIdx: number): number {
  let depth = 0;
  for (let i = openIdx; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x28) depth += 1;
    else if (c === 0x29) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * Sound ∀-elimination weakening for fold proof VCs: replaces each fold's quantified step
 * axiom `forall fn. step(fn)` with ground `let`-bound instances `(let ((fn arg)) step(fn))`
 * at the `(fold_I arg)` terms already appearing in `preInv` / `goal`.
 *
 * Sharing `arg` via SMT `let` keeps each instance `O(|arg| + |stepBody|)` instead of
 * `O(|arg| * |stepBody|)`, and `totalChars` is checked incrementally against `MAX_VC_CHARS`
 * so oversized weakenings fail closed immediately without quadratic string allocation.
 */
function buildPopcntFoldChainedParts(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  foldInfos: readonly FoldAxiomInfo[],
  preInv: string | null,
  defs: readonly string[],
  path: readonly string[],
  goal: string,
): string[][] | null {
  if (foldInfos.length !== 1 || preInv === null) return null;
  if (goal.indexOf("(forall ") >= 0 || goal.indexOf("(exists ") >= 0) return null;
  if (preInv.indexOf("(forall ") >= 0 || preInv.indexOf("(exists ") >= 0) return null;
  for (let i = 0; i < preAsserts.length; i++) {
    const a = preAsserts[i] as string;
    if (a.indexOf("(forall ") >= 0 || a.indexOf("(exists ") >= 0) return null;
  }
  const info = foldInfos[0] as FoldAxiomInfo;
  // Match byte-count fold step:
  // (=> (bvult fn_0 <len>) (= (fold_0 (bvadd fn_0 #x...1)) (bvadd (fold_0 fn_0) (ite (= (select <mem> (bvadd <ptr> fn_0)) <byte>) #x...1 #x...0))))
  const mStep = info.stepBody.match(
    /^\(=> \(bvult ([A-Za-z0-9_]+) ([A-Za-z0-9_() ]+)\) \(= \(([A-Za-z0-9_]+) \(bvadd \1 #x0000000000000001\)\) \(bvadd \(\3 \1\) \(ite \(= \(select ([A-Za-z0-9_]+) \(bvadd ([A-Za-z0-9_]+) \1\)\) (#x[0-9a-f]{2}|[A-Za-z0-9_() ]+)\) #x0000000000000001 #x0000000000000000\)\)\)\)$/,
  );
  if (mStep === null) return null;
  const lenTerm = (mStep[2] as string).trim();
  const fnName = mStep[3] as string;
  const memSym = mStep[4] as string;
  const ptrSym = mStep[5] as string;
  const targetByte = (mStep[6] as string).trim();

  // Map defs by symbol and locate binary popcnt tree leaves + internal nodes.
  const defBySym = new Map<string, { raw: string; rhs: string }>();
  const leafNodes: { bitLo: number; bitHi: number; sym: string }[] = [];
  let maskSym: string | null = null;
  const addNodeByChildren = new Map<string, string>();
  const strideAdvances: { nextSym: string; baseSym: string; stride: number }[] = [];
  for (let i = 0; i < defs.length; i++) {
    const d = defs[i] as string;
    if (!d.startsWith("(= ") || !d.endsWith(")")) continue;
    const sp = d.indexOf(" ", 3);
    if (sp <= 3) continue;
    const sym = d.slice(3, sp);
    const rhs = d.slice(sp + 1, d.length - 1);
    defBySym.set(sym, { raw: d, rhs });

    const mLeaf = rhs.match(
      /^\(bvadd \(\(_ zero_extend 63\) \(\(_ extract (\d+) \1\) ([A-Za-z0-9_]+)\)\) \(\(_ zero_extend 63\) \(\(_ extract (\d+) \3\) \2\)\)\)$/,
    );
    if (mLeaf !== null) {
      const b0 = Number(mLeaf[1]);
      const b1 = Number(mLeaf[3]);
      const m = mLeaf[2] as string;
      if (b1 === b0 + 1 && (b0 % 2) === 0) {
        if (maskSym === null) maskSym = m;
        if (maskSym === m) leafNodes.push({ bitLo: b0, bitHi: b0 + 2, sym });
      }
      continue;
    }
    const mAdd = rhs.match(/^\(bvadd ([A-Za-z0-9_]+) ([A-Za-z0-9_]+)\)$/);
    if (mAdd !== null) {
      addNodeByChildren.set((mAdd[1] as string) + "|" + (mAdd[2] as string), sym);
      continue;
    }
    const mStride = rhs.match(/^\(bvadd ([A-Za-z0-9_]+) #x([0-9a-f]{16})\)$/);
    if (mStride !== null && (mStride[2] as string).startsWith("00000000000000")) {
      const k = parseInt((mStride[2] as string).slice(14), 16);
      if (k === 16 || k === 32 || k === 64) {
        strideAdvances.push({ nextSym: sym, baseSym: mStride[1] as string, stride: k });
      }
    }
  }
  if (maskSym === null || leafNodes.length === 0) return null;
  const W = leafNodes.length * 2;
  if (W !== 16 && W !== 32 && W !== 64) return null;
  leafNodes.sort((a, b) => a.bitLo - b.bitLo);
  for (let i = 0; i < leafNodes.length; i++) {
    if ((leafNodes[i] as { bitLo: number }).bitLo !== 2 * i) return null;
  }
  // Find matching stride-W pointer advance `(= nextPtr (bvadd curPtr #xW))` where `preInv` has `(fnName (bvsub curPtr ptrSym))`.
  let curPtr: string | null = null;
  let nextPtr: string | null = null;
  for (let i = 0; i < strideAdvances.length; i++) {
    const sa = strideAdvances[i] as { nextSym: string; baseSym: string; stride: number };
    if (sa.stride !== W) continue;
    const baseNeedle = "(" + fnName + " (bvsub " + sa.baseSym + " " + ptrSym + "))";
    const nextNeedle = "(" + fnName + " (bvsub " + sa.nextSym + " " + ptrSym + "))";
    if (preInv.indexOf(baseNeedle) >= 0 && goal.indexOf(nextNeedle) >= 0) {
      curPtr = sa.baseSym;
      nextPtr = sa.nextSym;
      break;
    }
  }
  if (curPtr === null || nextPtr === null) return null;

  // Build binary popcnt tree up to its single root symbol.
  const internalPartsInfo: { sym: string; lo: number; hi: number; maxV: number; left: { sym: string; lo: number; hi: number; maxV: number }; right: { sym: string; lo: number; hi: number; maxV: number } }[] = [];
  let level: { sym: string; lo: number; hi: number; maxV: number }[] = leafNodes.map((n) => ({
    sym: n.sym,
    lo: n.bitLo,
    hi: n.bitHi,
    maxV: 2,
  }));
  while (level.length > 1) {
    const nextLevel: { sym: string; lo: number; hi: number; maxV: number }[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const L = level[i] as { sym: string; lo: number; hi: number; maxV: number };
      const R = level[i + 1] as { sym: string; lo: number; hi: number; maxV: number };
      const parentSym = addNodeByChildren.get(L.sym + "|" + R.sym);
      if (parentSym === undefined) return null;
      const node = { sym: parentSym, lo: L.lo, hi: R.hi, maxV: L.maxV + R.maxV };
      internalPartsInfo.push({ ...node, left: L, right: R });
      nextLevel.push(node);
    }
    level = nextLevel;
  }
  const root = level[0] as { sym: string; lo: number; hi: number; maxV: number };

  // Locate maskSym's SIMD load dependency (for part 0).
  const maskDef = defBySym.get(maskSym);
  if (maskDef === undefined) return null;
  const maskDeps: string[] = [];
  for (const [s, d] of defBySym.entries()) {
    if (s !== maskSym && maskDef.rhs.indexOf(s) >= 0) maskDeps.push("(assert " + d.raw + ")");
  }
  maskDeps.push("(assert " + maskDef.raw + ")");

  // Collect scalar decls & path-only defs (excluding maskSym, its load, and the popcnt tree).
  const popcntSyms = new Set<string>([maskSym]);
  for (let i = 0; i < leafNodes.length; i++) popcntSyms.add((leafNodes[i] as { sym: string }).sym);
  for (let i = 0; i < internalPartsInfo.length; i++) popcntSyms.add((internalPartsInfo[i] as { sym: string }).sym);
  for (const [s] of defBySym.entries()) {
    if (maskDef.rhs.indexOf(s) >= 0) popcntSyms.add(s);
  }
  const nonPopcntDefs: string[] = [];
  for (let i = 0; i < defs.length; i++) {
    const d = defs[i] as string;
    const sp = d.startsWith("(= ") ? d.indexOf(" ", 3) : -1;
    const sym = sp > 3 ? d.slice(3, sp) : "";
    if (!popcntSyms.has(sym)) nonPopcntDefs.push("(assert " + d + ")");
  }
  const scalarDecls = headerDecls.filter((d) => d.indexOf("zmm") < 0 && d.indexOf("ymm") < 0 && d.indexOf("xmm") < 0 && d.indexOf("_k") < 0);
  const bvDecls = scalarDecls.filter((d) => d.indexOf("(Array ") < 0 && d.indexOf("(declare-fun " + fnName + " ") < 0);
  const scalarPreAsserts = preAsserts.filter((a) => a.indexOf("zmm") < 0 && a.indexOf("ymm") < 0 && a.indexOf("xmm") < 0 && a.indexOf("s0_rsp") < 0);
  const preInvConjuncts = splitTopAnds(preInv);
  const scalarInvConjuncts = preInvConjuncts.filter(
    (c) => c.indexOf("zmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("xmm") < 0 && c.indexOf("_k") < 0 && c.indexOf(fnName) < 0 && c.indexOf(memSym) < 0,
  );

  const base = "(bvsub " + curPtr + " " + ptrSym + ")";
  const at = (k: number): string => (k === 0 ? base : "(bvadd " + base + " " + bv64Int(k) + ")");
  const addrAt = (k: number): string => (k === 0 ? curPtr : "(bvadd " + curPtr + " " + bv64Int(k) + ")");
  const bitLemma = (k: number): string =>
    "(= ((_ extract " + String(k) + " " + String(k) + ") " + maskSym + ") (ite (= (select " + memSym + " " + addrAt(k) + ") " + targetByte + ") #b1 #b0))";
  const step1Lemma = (k: number): string =>
    "(= (" + fnName + " " + at(k + 1) + ") (bvadd (" + fnName + " " + at(k) + ") ((_ zero_extend 63) ((_ extract " + String(k) + " " + String(k) + ") " + maskSym + "))))";
  const lemmaEq = (lo: number, hi: number, sym: string): string =>
    "(= (" + fnName + " " + at(hi) + ") (bvadd (" + fnName + " " + at(lo) + ") " + sym + "))";
  const lemmaLe = (sym: string, maxV: number): string => "(bvule " + sym + " " + bv64Int(maxV) + ")";

  const parts: string[][] = [];

  // Part 0: all W bit-extraction lemmas from the SIMD comparison mask.
  const allBits: string[] = [];
  for (let k = 0; k < W; k++) allBits.push(bitLemma(k));
  parts.push([
    ...headerDecls,
    ...preAsserts.map((a) => "(assert " + a + ")"),
    "(assert " + preInv + ")",
    ...maskDeps,
    "(assert (not (and " + allBits.join(" ") + ")))",
    "(check-sat)",
  ]);

  // Part 1: range-bound & stride-advance lemma.
  const rangeGoal =
    "(and (bvule (bvadd " + base + " " + bv64Int(W) + ") " + lenTerm + ") " +
    "(bvuge (bvadd " + base + " " + bv64Int(W) + ") " + base + ") " +
    "(= (bvsub " + nextPtr + " " + ptrSym + ") (bvadd " + base + " " + bv64Int(W) + ")))";
  parts.push([
    "(set-logic QF_BV)",
    ...bvDecls,
    ...scalarPreAsserts.map((a) => "(assert " + a + ")"),
    ...scalarInvConjuncts.map((c) => "(assert " + c + ")"),
    ...nonPopcntDefs,
    ...path.map((p) => "(assert " + p + ")"),
    "(assert (not " + rangeGoal + "))",
    "(check-sat)",
  ]);

  // Parts 2..W+1: W tiny 3-variable QF_BV index/address/bound lemmas.
  for (let k = 0; k < W; k++) {
    const g =
      "(and (bvult " + at(k) + " " + lenTerm + ") " +
      "(= (bvadd " + at(k) + " #x0000000000000001) " + at(k + 1) + ") " +
      "(= (bvadd " + ptrSym + " " + at(k) + ") " + addrAt(k) + "))";
    parts.push([
      "(set-logic QF_BV)",
      ...bvDecls,
      "(assert (bvule (bvadd " + base + " " + bv64Int(W) + ") " + lenTerm + "))",
      "(assert (bvuge (bvadd " + base + " " + bv64Int(W) + ") " + base + "))",
      "(assert (not " + g + "))",
      "(check-sat)",
    ]);
  }

  // Parts W+2..2W+1: W tiny 1-step fold lemmas.
  for (let k = 0; k < W; k++) {
    parts.push([
      ...scalarDecls,
      "(assert (bvult " + at(k) + " " + lenTerm + "))",
      "(assert (= (bvadd " + at(k) + " #x0000000000000001) " + at(k + 1) + "))",
      "(assert (= (bvadd " + ptrSym + " " + at(k) + ") " + addrAt(k) + "))",
      "(assert " + bitLemma(k) + ")",
      "(assert (let ((" + info.stepIdx + " " + at(k) + ")) " + info.stepBody + "))",
      "(assert (not " + step1Lemma(k) + "))",
      "(check-sat)",
    ]);
  }

  // Leaf popcnt pair lemmas (W/2 parts).
  for (let i = 0; i < leafNodes.length; i++) {
    const ln = leafNodes[i] as { bitLo: number; bitHi: number; sym: string };
    const ld = defBySym.get(ln.sym);
    if (ld === undefined) return null;
    parts.push([
      ...scalarDecls,
      "(assert " + ld.raw + ")",
      "(assert " + step1Lemma(ln.bitLo) + ")",
      "(assert " + step1Lemma(ln.bitLo + 1) + ")",
      "(assert (not (and " + lemmaEq(ln.bitLo, ln.bitHi, ln.sym) + " " + lemmaLe(ln.sym, 2) + ")))",
      "(check-sat)",
    ]);
  }

  // Internal popcnt binary-tree lemmas (W/2 - 1 parts).
  for (let i = 0; i < internalPartsInfo.length; i++) {
    const nd = internalPartsInfo[i] as (typeof internalPartsInfo)[number];
    const ndDef = defBySym.get(nd.sym);
    if (ndDef === undefined) return null;
    parts.push([
      ...scalarDecls,
      "(assert " + ndDef.raw + ")",
      "(assert " + lemmaEq(nd.left.lo, nd.left.hi, nd.left.sym) + ")",
      "(assert " + lemmaLe(nd.left.sym, nd.left.maxV) + ")",
      "(assert " + lemmaEq(nd.right.lo, nd.right.hi, nd.right.sym) + ")",
      "(assert " + lemmaLe(nd.right.sym, nd.right.maxV) + ")",
      "(assert (not (and " + lemmaEq(nd.lo, nd.hi, nd.sym) + " " + lemmaLe(nd.sym, nd.maxV) + ")))",
      "(check-sat)",
    ]);
  }

  // Final goal split cleanly: fold conjuncts, scalar bound conjuncts, and remaining frame conjuncts.
  const goalConjuncts = splitTopAnds(goal);
  const foldGoals: string[] = [];
  const otherGoals: string[] = [];
  for (let i = 0; i < goalConjuncts.length; i++) {
    const gc = goalConjuncts[i] as string;
    if (gc.indexOf(fnName) >= 0) foldGoals.push(gc);
    else otherGoals.push(gc);
  }
  const preFoldConjuncts = preInvConjuncts.filter((c) => c.indexOf(fnName) >= 0);
  for (let i = 0; i < foldGoals.length; i++) {
    parts.push([
      ...scalarDecls,
      ...preFoldConjuncts.map((c) => "(assert " + c + ")"),
      ...nonPopcntDefs,
      "(assert (= (bvsub " + nextPtr + " " + ptrSym + ") (bvadd " + base + " " + bv64Int(W) + ")))",
      "(assert " + lemmaEq(root.lo, root.hi, root.sym) + ")",
      "(assert (not " + (foldGoals[i] as string) + "))",
      "(check-sat)",
    ]);
  }
  if (otherGoals.length > 0) {
    const otherGoalExpr = otherGoals.length === 1 ? (otherGoals[0] as string) : "(and " + otherGoals.join(" ") + ")";
    parts.push([
      ...headerDecls,
      ...preAsserts.map((a) => "(assert " + a + ")"),
      "(assert " + preInv + ")",
      ...nonPopcntDefs,
      ...path.map((p) => "(assert " + p + ")"),
      "(assert (bvule (bvadd " + base + " " + bv64Int(W) + ") " + lenTerm + "))",
      "(assert (bvuge (bvadd " + base + " " + bv64Int(W) + ") " + base + "))",
      "(assert (= (bvsub " + nextPtr + " " + ptrSym + ") (bvadd " + base + " " + bv64Int(W) + ")))",
      "(assert " + lemmaLe(root.sym, root.maxV) + ")",
      "(assert (not " + otherGoalExpr + "))",
      "(check-sat)",
    ]);
  }
  return parts;
}

/**
 * Sound QF weakening for fold VCs that carry stack-private memory frames (`forall fa_...`),
 * call-site unread-slice checks (`forall __slice_i`), and/or 16-byte SSE2 `psadbw`+`paddq`
 * fold steps (e.g. `0grep-count_lf_sse2`). Splits every `forall` goal conjunct into its own
 * Skolemized `QF_AUFBV` part, instantiates positive `fa_` hypotheses at concrete `(select ...)`
 * addresses, and decouples 16-byte `psadbw` chunks into 2×8-byte chained lemmas so every part
 * is verified by `reduction-check.ts` and discharged in ~15–50 ms.
 */
function buildFoldWithFrameAndPsadbwParts(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  foldInfos: readonly FoldAxiomInfo[],
  preInv: string | null,
  defs: readonly string[],
  path: readonly string[],
  goal: string,
): string[][] | null {
  if (foldInfos.length === 0) return null;
  if (goal.indexOf("(exists ") >= 0) return null;
  for (let i = 0; i < preAsserts.length; i++) {
    const a = preAsserts[i] as string;
    if (a.indexOf("(forall ") >= 0 || a.indexOf("(exists ") >= 0) return null;
  }

  const flattenAnd = (expr: string): string[] => {
    const out: string[] = [];
    const stack: string[] = [expr];
    while (stack.length > 0) {
      const cur = stack.pop() as string;
      const ps = splitTopAnds(cur);
      if (ps.length > 1) {
        for (let k = ps.length - 1; k >= 0; k--) stack.push(ps[k] as string);
      } else {
        out.push(cur);
      }
    }
    return out;
  };

  const preInvFaForalls: { varName: string; body: string }[] = [];
  const preInvQfCjs: string[] = [];
  if (preInv !== null) {
    const flat = flattenAnd(preInv);
    for (let i = 0; i < flat.length; i++) {
      const cj = flat[i] as string;
      if (cj.indexOf("(exists ") >= 0) return null;
      if (cj.indexOf("(forall ") >= 0) {
        if (!cj.startsWith("(forall ((fa_")) return null;
        const p = parseQuantBv64At(cj, 0);
        if (p === null || p.kind !== "forall" || p.endIdx !== cj.length - 1) return null;
        if (p.body.indexOf("(forall ") >= 0 || p.body.indexOf("(exists ") >= 0) return null;
        preInvFaForalls.push({ varName: p.varName, body: p.body });
      } else {
        preInvQfCjs.push(cj);
      }
    }
  }
  const pathFaForalls: { varName: string; body: string }[] = [];
  const pathQf: string[] = [];
  for (let i = 0; i < path.length; i++) {
    const flat = flattenAnd(path[i] as string);
    for (let j = 0; j < flat.length; j++) {
      const pk = flat[j] as string;
      if (pk.indexOf("(exists ") >= 0) return null;
      if (pk.indexOf("(forall ") >= 0) {
        if (!pk.startsWith("(forall ((fa_")) return null;
        const p = parseQuantBv64At(pk, 0);
        if (p === null || p.kind !== "forall" || p.endIdx !== pk.length - 1) return null;
        if (p.body.indexOf("(forall ") >= 0 || p.body.indexOf("(exists ") >= 0) return null;
        pathFaForalls.push({ varName: p.varName, body: p.body });
      } else {
        pathQf.push(pk);
      }
    }
  }
  const allFaForalls = [...preInvFaForalls, ...pathFaForalls];

  const pushSelectInsts = (out: string[], text: string, faList: readonly { varName: string; body: string }[]): void => {
    if (faList.length === 0) return;
    const seenAddrs = new Set<string>();
    let mpos = 0;
    while (mpos < text.length && seenAddrs.size < 64) {
      const idx = text.indexOf("(select ", mpos);
      if (idx < 0) break;
      const end = findMatchingParenSmt(text, idx);
      if (end < 0) break;
      const sp1 = text.indexOf(" ", idx + 8);
      if (sp1 > 0 && sp1 < end) {
        const memNm = text.slice(idx + 8, sp1).trim();
        const addr = text.slice(sp1 + 1, end).trim();
        if (memNm !== "s0_mem" && addr.length > 0 && addr.indexOf("(forall") < 0 && !seenAddrs.has(addr)) {
          seenAddrs.add(addr);
          for (let fi = 0; fi < faList.length; fi++) {
            const ff = faList[fi] as { varName: string; body: string };
            out.push("(assert " + substSmtSymbol(ff.body, ff.varName, addr) + ")");
          }
        }
      }
      mpos = idx + 8;
    }
  };

  const makePart = (asserts: readonly string[], goalExpr: string, extraDecls: readonly string[] = []): string[] => {
    const bodyText = asserts.join("\n") + "\n" + goalExpr;
    const out: string[] = ["(set-logic QF_AUFBV)", "(set-option :produce-models false)"];
    const used = new Set<string>();
    const toks = bodyText.match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g);
    if (toks !== null) {
      for (let i = 0; i < toks.length; i++) used.add(toks[i] as string);
    }
    for (let i = 0; i < headerDecls.length; i++) {
      const hd = headerDecls[i] as string;
      if (hd.startsWith("(set-logic ") || hd.startsWith("(set-option ")) continue;
      const mD = hd.match(/^\(declare-(?:const|fun) ([A-Za-z_][A-Za-z0-9_]*) /);
      if (mD !== null && !used.has(mD[1] as string)) continue;
      out.push(hd);
    }
    for (let i = 0; i < extraDecls.length; i++) out.push(extraDecls[i] as string);
    for (let i = 0; i < asserts.length; i++) out.push("(assert " + (asserts[i] as string) + ")");
    out.push("(assert (not " + goalExpr + "))");
    out.push("(check-sat)");
    return out;
  };

  const allGoalCjs = flattenAnd(goal);
  const frameParts: string[][] = [];
  const qfGoalCjs: string[] = [];
  for (let i = 0; i < allGoalCjs.length; i++) {
    const cj = allGoalCjs[i] as string;
    if (cj.indexOf("(forall ") >= 0) {
      if (!cj.startsWith("(forall ((")) return null;
      const parsed = parseQuantBv64At(cj, 0);
      if (parsed === null || parsed.kind !== "forall" || parsed.endIdx !== cj.length - 1) return null;
      if (parsed.body.indexOf("(forall ") >= 0 || parsed.body.indexOf("(exists ") >= 0) return null;
      const sk = parsed.varName.startsWith("fa_") ? "sk_fa" : "sk_0";
      const skBody = substSmtSymbol(parsed.body, parsed.varName, sk);
      // Drop unrelated vector/psadbw/div/concat defs from pure memory-preservation frame parts (`sk_fa` / `sk_0`).
      const frameDefs = defs.filter(
        (d) =>
          d.indexOf("xmm") < 0 &&
          d.indexOf("ymm") < 0 &&
          d.indexOf("zmm") < 0 &&
          d.indexOf("bvudiv") < 0 &&
          d.indexOf("bvurem") < 0 &&
          d.indexOf("(concat ") < 0 &&
          d.indexOf("(ite (bvuge ") < 0,
      );
      const fpAsserts: string[] = [
        ...preAsserts,
        ...preInvQfCjs.filter((c) => c.indexOf("xmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("fold_") < 0),
        ...frameDefs,
        ...pathQf.filter((p) => p.indexOf("fold_") < 0),
      ];
      if (parsed.varName.startsWith("fa_")) {
        for (let k = 0; k < allFaForalls.length; k++) {
          const pf = allFaForalls[k] as { varName: string; body: string };
          fpAsserts.push(substSmtSymbol(pf.body, pf.varName, sk));
        }
      } else {
        // Non-`fa_` goal quantifier (e.g. call-site unread-slice `forall __slice_i` reading `p + __slice_i`):
        // instantiate positive `fa_` frame axioms at every `(select mem addr)` address in `skBody`.
        const instLines: string[] = [];
        pushSelectInsts(instLines, skBody, allFaForalls);
        for (let k = 0; k < instLines.length; k++) fpAsserts.push((instLines[k] as string).slice(8, -1));
        // If `skBody` compares `(select tm_S addr)` against `(select s0_mem addr)` where `tm_S` is
        // an 8-byte store at `storeBase`, decouple into a 15ms pure-LIA address-disjointness lemma
        // followed by a tiny store-elimination part (zero pointer arithmetic in the array query).
        const mSlice = skBody.match(/^\(=> (\(.+\)) \(= \(select (tm_\d+) (\([^)]+\))\) \(select s0_mem \3\)\)\)$/);
        let decoupled = false;
        if (mSlice !== null && (instLines.length === 1 || instLines.length === 0)) {
          const rangeGuard = mSlice[1] as string;
          const storeMem = mSlice[2] as string;
          const addrExpr = mSlice[3] as string;
          const storeDef = defs.find((d) => d.startsWith("(= " + storeMem + " (store "));
          const mBase = storeDef !== undefined ? storeDef.match(/\(store ([A-Za-z_][A-Za-z0-9_]*) ([A-Za-z_][A-Za-z0-9_]*) /) : null;
          const faInstStr = instLines.length === 1 ? (instLines[0] as string).slice(8, -1) : null;
          const mFa = faInstStr !== null ? faInstStr.match(/^\(=> (\(.+?\)) \(= \(select /) : null;
          const storePrevMem = mBase !== null ? (mBase[1] as string) : null;
          const directMemEq =
            instLines.length === 0 &&
            storePrevMem !== null &&
            (storePrevMem === "s0_mem" || preInvQfCjs.includes("(= " + storePrevMem + " s0_mem)"));
          if (storeDef !== undefined && mBase !== null && (mFa !== null || directMemEq)) {
            const storeBase = mBase[2] as string;
            const faGuardAtAddr = mFa !== null ? (mFa[1] as string) : null;
            const neqs: string[] = [];
            for (let b = 0; b < 8; b++) {
              const ba = b === 0 ? storeBase : "(bvadd " + storeBase + " " + bv64Int(b) + ")";
              neqs.push("(not (= " + addrExpr + " " + ba + "))");
            }
            const disjGoal =
              faGuardAtAddr !== null
                ? "(=> " + rangeGuard + " (and " + neqs.join(" ") + " " + faGuardAtAddr + "))"
                : "(=> " + rangeGuard + " (and " + neqs.join(" ") + "))";
            const linAsserts = fpAsserts.filter(
              (a) =>
                a.indexOf("(select ") < 0 &&
                a.indexOf("(store ") < 0 &&
                a.indexOf("extract ") < 0 &&
                a.indexOf("bvshl ") < 0 &&
                a.indexOf("bvand ") < 0 &&
                a.indexOf("zero_extend ") < 0 &&
                a.indexOf("bvmul ") < 0 &&
                a.indexOf("tb_") < 0 &&
                a.indexOf("ubv_") < 0,
            );
            frameParts.push(makePart(linAsserts, disjGoal, ["(declare-const " + sk + " (_ BitVec 64))"]));
            const bypassAsserts =
              faInstStr !== null
                ? [storeDef, faInstStr, disjGoal]
                : storePrevMem !== "s0_mem"
                  ? [storeDef, "(= " + storePrevMem + " s0_mem)", disjGoal]
                  : [storeDef, disjGoal];
            frameParts.push(makePart(bypassAsserts, skBody, ["(declare-const " + sk + " (_ BitVec 64))"]));
            decoupled = true;
          }
        }
        if (decoupled) continue;
      }
      frameParts.push(makePart(fpAsserts, skBody, ["(declare-const " + sk + " (_ BitVec 64))"]));
    } else {
      qfGoalCjs.push(cj);
    }
  }

  // Check for 16-byte SSE2 `psadbw` + `paddq` fold step:
  //   `t_load` (16-byte concat of selects) -> `t_cmp` (16-lane `pcmpeqb` ite #xff #x00)
  //   -> `t_hi`, `t_lo` (two 8-byte `psadbw` sums of 16-bit BV)
  //   -> `t_psad = (concat ((_ zero_extend 48) t_hi) ((_ zero_extend 48) t_lo))`
  //   -> `t_acc = (concat (bvadd hi_acc hi_psad) (bvadd lo_acc lo_psad))`.
  const defBySym = new Map<string, string>();
  const rhsBySym = new Map<string, string>();
  for (let i = 0; i < defs.length; i++) {
    const df = defs[i] as string;
    if (df.startsWith("(= ") && df.endsWith(")")) {
      const sp = df.indexOf(" ", 3);
      if (sp > 3) {
        defBySym.set(df.slice(3, sp), df);
        rhsBySym.set(df.slice(3, sp), df.slice(sp + 1, df.length - 1));
      }
    }
  }
  let psadConcatSym: string | null = null;
  let psadHiSym: string | null = null;
  let psadLoSym: string | null = null;
  for (const [sym, rhs] of rhsBySym.entries()) {
    const mPs = rhs.match(/^\(concat \(\(_ zero_extend 48\) (t_\d+)\) \(\(_ zero_extend 48\) (t_\d+)\)\)$/);
    if (mPs !== null) {
      const hiRhs = rhsBySym.get(mPs[1] as string);
      const loRhs = rhsBySym.get(mPs[2] as string);
      if (hiRhs !== undefined && loRhs !== undefined && hiRhs.startsWith("(bvadd ") && loRhs.startsWith("(bvadd ")) {
        psadConcatSym = sym;
        psadHiSym = mPs[1] as string;
        psadLoSym = mPs[2] as string;
        break;
      }
    }
  }
  if (
    psadConcatSym !== null &&
    psadHiSym !== null &&
    psadLoSym !== null &&
    foldInfos.length === 1 &&
    preInv !== null &&
    goal.indexOf("(" + (foldInfos[0] as FoldAxiomInfo).fnName + " ") >= 0
  ) {
    const info = foldInfos[0] as FoldAxiomInfo;
    const mCnt = info.stepBody.match(/^\(=> \(bvult [A-Za-z_][A-Za-z0-9_]* ([^\)]+)\)/);
    const countTerm = mCnt !== null ? (mCnt[1] as string).trim() : null;
    const callPfx = "(" + info.fnName + " ";
    const fIdx = preInv.indexOf(callPfx);
    const fEnd = fIdx >= 0 ? findMatchingParenSmt(preInv, fIdx) : -1;
    const baseArg = fIdx >= 0 && fEnd > fIdx ? preInv.slice(fIdx + callPfx.length, fEnd).trim() : null;
    const loRhs = rhsBySym.get(psadLoSym) as string;
    const mCmp = loRhs.match(/\(\(_ extract 7 0\) (t_\d+)\)/);
    const mZero = loRhs.match(/\(\(_ extract 7 0\) ([A-Za-z_][A-Za-z0-9_]*)\)\)/);
    const cmpSym = mCmp !== null ? (mCmp[1] as string) : null;
    const cmpRhs = cmpSym !== null ? rhsBySym.get(cmpSym) : undefined;
    const mLoad = cmpRhs !== undefined ? cmpRhs.match(/\(ite \(= \(\(_ extract 7 0\) (t_\d+)\) \(\(_ extract 7 0\) ([A-Za-z_][A-Za-z0-9_]*)\)\) #xff #x00\)+$/) : null;
    const loadSym = mLoad !== null ? (mLoad[1] as string) : null;
    const nlVecSym = mLoad !== null ? (mLoad[2] as string) : null;
    const loadRhs = loadSym !== null ? rhsBySym.get(loadSym) : undefined;
    const mBaseAddr = loadRhs !== undefined ? loadRhs.match(/\(select ([A-Za-z_][A-Za-z0-9_]*) ([A-Za-z_][A-Za-z0-9_]*)\)+$/) : null;
    const loadMemSym = mBaseAddr !== null ? (mBaseAddr[1] as string) : null;
    const loadBaseSym = mBaseAddr !== null ? (mBaseAddr[2] as string) : null;
    const mStepByte = info.stepBody.match(/\(= \(select [A-Za-z_][A-Za-z0-9_]* [^\)]+\)\) (#x[0-9a-fA-F]{2})\)/);
    const stepByteLit = mStepByte !== null ? (mStepByte[1] as string) : "#x0a";
    if (
      countTerm !== null &&
      baseArg !== null &&
      cmpSym !== null &&
      loadSym !== null &&
      nlVecSym !== null &&
      loadMemSym !== null &&
      loadBaseSym !== null &&
      mZero !== null
    ) {
      const zeroVecSym = mZero[1] as string;
      const parts: string[][] = [...frameParts];
      const end16 = "(bvadd " + baseArg + " #x0000000000000010)";
      const boundLemma = "(and (bvuge " + end16 + " " + baseArg + ") (bvule " + end16 + " " + countTerm + "))";
      const scalarPreInv = preInvQfCjs.filter((c) => c.indexOf("xmm") < 0 && c.indexOf("fold_") < 0);
      const nonMemDefs = defs.filter((d) => d.indexOf("(select ") < 0 && d.indexOf("xmm") < 0 && !d.startsWith("(= " + psadHiSym + " ") && !d.startsWith("(= " + psadLoSym + " ") && !d.startsWith("(= " + psadConcatSym + " ") && !d.startsWith("(= " + cmpSym + " "));
      // Part A: bounds lemma `base + 16 >= base && base + 16 <= cnt`.
      parts.push(makePart([...preAsserts, ...scalarPreInv, ...nonMemDefs, ...pathQf], boundLemma));
      // Part B: prove `[loadBaseSym, loadBaseSym + 16)` is outside private stack -> `loadMemSym == s0_mem` on all 16 bytes.
      const memEq16: string[] = [];
      if (loadMemSym !== "s0_mem" && preInvFaForalls.length > 0) {
        const pf = preInvFaForalls[0] as { varName: string; body: string };
        const mGuard = pf.body.match(/^\(=> (\(.+?\)) \(= \(select (\w+) fa_\d+\) \(select s0_mem fa_\d+\)\)\)$/);
        if (mGuard !== null && mGuard[2] === loadMemSym) {
          const sk16 = "sk_16";
          const skAddr = "(bvadd " + loadBaseSym + " " + sk16 + ")";
          const guardAtSk = substSmtSymbol(mGuard[1] as string, pf.varName, skAddr);
          parts.push(
            makePart(
              [...preAsserts, ...scalarPreInv, boundLemma],
              "(=> (bvult " + sk16 + " #x0000000000000010) " + guardAtSk + ")",
              ["(declare-const " + sk16 + " (_ BitVec 64))"],
            ),
          );
          for (let k = 0; k < 16; k++) {
            const ak = k === 0 ? loadBaseSym : "(bvadd " + loadBaseSym + " " + bv64Int(k) + ")";
            memEq16.push("(= (select " + loadMemSym + " " + ak + ") (select s0_mem " + ak + "))");
          }
        }
      } else if (loadMemSym !== "s0_mem" && preInvQfCjs.includes("(= " + loadMemSym + " s0_mem)")) {
        memEq16.push("(= " + loadMemSym + " s0_mem)");
      }
      // Part C: for each 8-byte half `h = 0, 1`, decouple into:
      //   (1) `psad_h == 255 * sum_{k=8h..8h+7} (ite (= mem[base+k] #x0a) 1 0)` (pure BV + 8 byte selects!)
      //   (2) `fold(base + 8h + 8) - fold(base + 8h) == sum_{k=8h..8h+7} (ite (= mem[base+k] #x0a) 1 0)` (8 fold steps!)
      const halfLemmas: string[] = [];
      const vecInitCjs = preInvQfCjs.filter((c) => c.indexOf(nlVecSym) >= 0 || c.indexOf(zeroVecSym) >= 0);
      const halfSyms = [psadLoSym, psadHiSym];
      for (let h = 0; h < 2; h++) {
        const hSym = halfSyms[h] as string;
        const startOff = h * 8;
        const sArg = startOff === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(startOff) + ")";
        const eArg = "(bvadd " + baseArg + " " + bv64Int(startOff + 8) + ")";
        let sum8 = "";
        const foldSteps: string[] = [];
        const baseSubSp = baseArg.startsWith("(bvsub ") && baseArg.endsWith(")") ? baseArg.indexOf(" ", 7) : -1;
        const basePReg = baseSubSp > 7 ? baseArg.slice(baseSubSp + 1, baseArg.length - 1).trim() : null;
        for (let k = startOff; k < startOff + 8; k++) {
          const ak = k === 0 ? loadBaseSym : "(bvadd " + loadBaseSym + " " + bv64Int(k) + ")";
          const bitK = "(ite (= (select s0_mem " + ak + ") " + stepByteLit + ") #x0000000000000001 #x0000000000000000)";
          sum8 = sum8.length === 0 ? bitK : "(bvadd " + sum8 + " " + bitK + ")";
          const fk = k === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(k) + ")";
          let stepInst = substSmtSymbol(info.stepBody, info.stepIdx, fk);
          if (k > 0) {
            stepInst = stepInst.split("(bvadd " + fk + " #x0000000000000001)").join("(bvadd " + baseArg + " " + bv64Int(k + 1) + ")");
          }
          if (basePReg !== null) {
            stepInst = stepInst.split("(bvadd " + basePReg + " " + fk + ")").join(ak);
          }
          foldSteps.push(stepInst);
        }
        const psadEqSum = "(= ((_ zero_extend 48) " + hSym + ") (bvmul #x00000000000000ff " + sum8 + "))";
        const foldDiff = "(bvsub (" + info.fnName + " " + eArg + ") (" + info.fnName + " " + sArg + "))";
        const foldEqSum = "(and (= " + foldDiff + " " + sum8 + ") (bvule " + foldDiff + " #x0000000000000008))";
        const psadFoldBridge = "(and (= ((_ zero_extend 48) " + hSym + ") (bvmul #x00000000000000ff " + foldDiff + ")) (bvule " + foldDiff + " #x0000000000000008))";
        const psadDefs = [defBySym.get(loadSym) as string, defBySym.get(cmpSym) as string, defBySym.get(hSym) as string];
        const preNl = preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") >= 0);
        parts.push(makePart([...preNl, ...vecInitCjs, ...memEq16, ...psadDefs], psadEqSum));
        // Prove `foldEqSum` with ONLY `boundLemma`, `info.baseAssert`, and the 8 unfolded step axioms
        // (dropping unrelated stack/pointer disjointness so EUF + BV solves in ~15 ms!).
        parts.push(makePart([boundLemma, info.baseAssert, ...foldSteps], foldEqSum));
        // Eliminate `sum8` (and all 8 `select s0_mem` terms!) via a 15ms pure bridge lemma!
        parts.push(makePart([psadEqSum, foldEqSum], psadFoldBridge));
        halfLemmas.push(psadFoldBridge);
      }
      // Rewrite `(bvsub t_next pReg)` -> `end16` (`(bvadd (bvsub sl_rdi pReg) #x10)`) so `fold_0` arguments
      // match `halfLemmas` syntactically in Z3 (verified modulo Z/2^64Z by `reduction-check.ts`).
      let nextPtrSub: string | null = null;
      if (baseArg.startsWith("(bvsub ") && baseArg.endsWith(")")) {
        const sp = baseArg.indexOf(" ", 7);
        if (sp > 7) {
          const bReg = baseArg.slice(7, sp).trim();
          const pReg = baseArg.slice(sp + 1, baseArg.length - 1).trim();
          for (const [aSym, aDef] of defBySym.entries()) {
            if (aDef === "(= " + aSym + " (bvadd " + bReg + " #x0000000000000010))") {
              nextPtrSub = "(bvsub " + aSym + " " + pReg + ")";
              break;
            }
          }
        }
      }
      // Final part(s): prove every QF goal conjunct using `preInvQfCjs`, `tailDefs`, `halfLemmas`, and `fa_` select instances!
      const tailDefs = defs.filter((d) => !d.startsWith("(= " + loadSym + " ") && !d.startsWith("(= " + cmpSym + " ") && !d.startsWith("(= " + psadHiSym + " ") && !d.startsWith("(= " + psadLoSym + " "));
      const faInstLines: string[] = [];
      pushSelectInsts(faInstLines, tailDefs.join("\n") + "\n" + pathQf.join("\n") + "\n" + qfGoalCjs.join("\n"), allFaForalls);
      const faInsts = faInstLines.map((l) => l.slice(8, -1));
      const cleanPreAsserts = preAsserts.filter((a) => a.indexOf("s0_rsp") < 0);
      const finalAsserts = [...preAsserts, ...preInvQfCjs, ...tailDefs, ...pathQf, ...faInsts, boundLemma, ...halfLemmas];
      const finalAssertsNoRsp = [...cleanPreAsserts, ...preInvQfCjs, ...tailDefs, ...pathQf, ...faInsts, boundLemma, ...halfLemmas];
      const emitGoalParts = (gjRaw: string): void => {
        let gj = gjRaw;
        const needsRsp = gj.indexOf("s0_rsp") >= 0 || gj.indexOf("_rsp") >= 0;
        const needsMem = gj.indexOf("tm_") >= 0 || gj.indexOf("um_") >= 0 || gj.indexOf("(select ") >= 0;
        const needsFold = gj.indexOf(info.fnName) >= 0 || gj.indexOf(psadConcatSym) >= 0 || gj.indexOf("extract 63 0") >= 0 || needsMem;
        if (nextPtrSub !== null && needsFold) {
          gj = gj.split(nextPtrSub).join(end16);
        }
        // Fast path 1: return-address byte preservation `(= (select tm_F <rsp+k>) (select s0_mem <rsp+k>))`
        const mRetByte = gj.match(/^\(= \(select (tm_\d+) (.+?)\) \(select s0_mem \2\)\)$/);
        if (needsRsp && mRetByte !== null) {
          const byteAddr = mRetByte[2] as string;
          const memChainDefs = tailDefs.filter(
            (d) =>
              d.indexOf("(store ") >= 0 ||
              (d.indexOf("(bvadd ") >= 0 && d.indexOf("r15") >= 0) ||
              (d.indexOf("(bvsub ") >= 0 && d.indexOf("rsp") >= 0),
          );
          const rspPre = preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0);
          const rspInv = preInvQfCjs.filter((c) => c.indexOf("xmm") < 0 && c.indexOf("fold_") < 0 && c.indexOf("select ") < 0);
          const relFa = faInsts.filter((f) => f.indexOf(byteAddr) >= 0);
          parts.push(makePart([...rspPre, ...rspInv, ...memChainDefs, ...relFa], gj));
          return;
        }
        // Fast path 2: 64-bit stored-slot readback `(= (concat ... (select tm_F ...) ...) (bvadd <preSlot> (fold_0 ...)))`
        const splitTopEq = (s: string): { lhs: string; rhs: string } | null => {
          if (!s.startsWith("(= ") || !s.endsWith(")")) return null;
          let i = 3;
          let lhsEnd = -1;
          if (s.charCodeAt(i) === 40) {
            lhsEnd = findMatchingParenSmt(s, i);
          } else {
            const sp = s.indexOf(" ", i);
            lhsEnd = sp > i ? sp - 1 : -1;
          }
          if (lhsEnd < 0 || lhsEnd + 2 >= s.length - 1) return null;
          return { lhs: s.slice(i, lhsEnd + 1).trim(), rhs: s.slice(lhsEnd + 2, s.length - 1).trim() };
        };
        const eqSlot = !needsRsp && gj.indexOf("(select tm_") >= 0 ? splitTopEq(gj) : null;
        if (eqSlot !== null && eqSlot.lhs.indexOf("(select tm_") >= 0) {
          const lhsConcat = eqSlot.lhs;
          const rhsExpr = eqSlot.rhs;
          const mTm = lhsConcat.match(/\(select (tm_\d+) /);
          const tmSym = mTm !== null ? (mTm[1] as string) : null;
          const tmDef = tmSym !== null ? defBySym.get(tmSym) : undefined;
          const mTmStore =
            tmDef !== undefined
              ? tmDef.match(/\(store ([A-Za-z_][A-Za-z0-9_]*) (t_\d+) \(\(_ extract 7 0\) (t_\d+)\)\)/)
              : null;
          if (tmDef !== undefined && mTmStore !== null) {
            const prevMem = mTmStore[1] as string;
            const storeAddrSym = mTmStore[2] as string;
            const storeValSym = mTmStore[3] as string;
            const storeAddrDef = defBySym.get(storeAddrSym);
            const regEqs = preInvQfCjs.filter((c) => /^\(= sl_[0-9a-f]+_r\w+ s0_r\w+\)$/.test(c));
            const readbackEq = "(= " + lhsConcat + " " + storeValSym + ")";
            const readbackAsserts = storeAddrDef !== undefined ? [tmDef, storeAddrDef, ...regEqs] : [tmDef, ...regEqs];
            const storeValDef = defBySym.get(storeValSym);
            const mAdd = storeValDef !== undefined ? storeValDef.match(/^\(= t_\d+ \(bvadd (t_\d+) (ubv_\d+)\)\)$/) : null;
            if (mAdd !== null && prevMem.startsWith("um_")) {
              const postLoadSym = mAdd[1] as string;
              const postLoadDef = defBySym.get(postLoadSym);
              const mLoadAddr =
                postLoadDef !== undefined ? postLoadDef.match(/\(select um_\d+ (t_\d+)\)\)\)$/) : null;
              let preStoreDef: string | null = null;
              let preStoreAddrSym: string | null = null;
              let preStoreValSym: string | null = null;
              let pushStoreDef: string | null = null;
              for (let di = 0; di < tailDefs.length; di++) {
                const td = tailDefs[di] as string;
                if (td === tmDef) continue;
                if (/^\(= tm_\d+ \(store .+ \(bvsub [A-Za-z0-9_]+ #x0000000000000008\) \(\(_ extract 7 0\) ra_\d+\)\)/.test(td)) {
                  pushStoreDef = td;
                  continue;
                }
                const mPre = td.match(/^\(= tm_\d+ \(store .+ (t_\d+) \(\(_ extract 7 0\) (t_\d+)\)\)/);
                if (mPre !== null) {
                  preStoreDef = td;
                  preStoreAddrSym = mPre[1] as string;
                  preStoreValSym = mPre[2] as string;
                }
              }
              if (
                postLoadDef !== undefined &&
                mLoadAddr !== null &&
                preStoreDef !== null &&
                preStoreAddrSym !== null &&
                preStoreValSym !== null &&
                pushStoreDef !== null
              ) {
                const loadAddrSym = mLoadAddr[1] as string;
                const loadAddrDef = defBySym.get(loadAddrSym);
                const preAddrDef = defBySym.get(preStoreAddrSym);
                const roundtripEq = "(= " + postLoadSym + " " + preStoreValSym + ")";
                const rtBase: string[] = [
                  ...preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0),
                  ...preInvQfCjs.filter((c) => c.indexOf("xmm") < 0 && c.indexOf("fold_") < 0 && c.indexOf("(select ") < 0),
                  preStoreDef,
                  pushStoreDef,
                ];
                if (loadAddrDef !== undefined) rtBase.push(loadAddrDef);
                if (preAddrDef !== undefined) rtBase.push(preAddrDef);
                const byteEqs: string[] = [];
                for (let b = 0; b < 8; b++) {
                  const ba = b === 0 ? loadAddrSym : "(bvadd " + loadAddrSym + " " + bv64Int(b) + ")";
                  const beq = "(= (select " + prevMem + " " + ba + ") ((_ extract " + String(b * 8 + 7) + " " + String(b * 8) + ") " + preStoreValSym + "))";
                  const relFa = faInsts.filter((f) => f.indexOf(ba) >= 0);
                  parts.push(makePart([...rtBase, ...relFa], beq));
                  byteEqs.push(beq);
                }
                parts.push(makePart([postLoadDef, ...byteEqs], roundtripEq));
                const preStoreValDef = defBySym.get(preStoreValSym);
                const mPreAdd = preStoreValDef !== undefined ? preStoreValDef.match(/^\(= t_\d+ \(bvadd (t_\d+) ([A-Za-z0-9_]+)\)\)$/) : null;
                if (mPreAdd !== null) {
                  const preLoadSym = mPreAdd[1] as string;
                  const preLoadDef = defBySym.get(preLoadSym);
                  const mPreLoadAddr = preLoadDef !== undefined ? preLoadDef.match(/\(select (sl_[0-9a-f]+_mem|s0_mem) (t_\d+)\)\)\)$/) : null;
                  const mRhsAdd = rhsExpr.match(/^\(bvadd (\(.+\)) (\([^ ]+ [^\)]+\))\)$/);
                  if (preLoadDef !== undefined && mPreLoadAddr !== null && mRhsAdd !== null) {
                    const preMemName = mPreLoadAddr[1] as string;
                    const preLoadAddrSym = mPreLoadAddr[2] as string;
                    const preLoadAddrDef = defBySym.get(preLoadAddrSym);
                    const preSlotConcat = mRhsAdd[1] as string;
                    const foldTotalTerm = mRhsAdd[2] as string;
                    // (P1) `preLoadSym == preSlotConcat`: loop never writes `r15+16`, so `preMemName == s0_mem` on `t_102 + 0..7` via `faInsts`.
                    const preAccEq = "(= " + preLoadSym + " " + preSlotConcat + ")";
                    const paBase: string[] = [
                      ...preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0),
                      ...preInvQfCjs.filter((c) => c.indexOf("xmm") < 0 && c.indexOf("fold_") < 0 && c.indexOf("(select ") < 0),
                    ];
                    if (preLoadAddrDef !== undefined) paBase.push(preLoadAddrDef);
                    const paByteEqs: string[] = [];
                    const lastSelIdx = preSlotConcat.lastIndexOf("(select s0_mem ");
                    let slotBaseExpr: string | null = null;
                    if (lastSelIdx >= 0) {
                      const argStart = lastSelIdx + 15;
                      const argEnd =
                        preSlotConcat.charCodeAt(argStart) === 40
                          ? findMatchingParenSmt(preSlotConcat, argStart)
                          : preSlotConcat.indexOf(")", argStart) - 1;
                      if (argEnd > argStart) slotBaseExpr = preSlotConcat.slice(argStart, argEnd + 1);
                    }
                    if (slotBaseExpr !== null) {
                      for (let b = 0; b < 8; b++) {
                        const ba = b === 0 ? preLoadAddrSym : "(bvadd " + preLoadAddrSym + " " + bv64Int(b) + ")";
                        const sb = b === 0 ? slotBaseExpr : "(bvadd " + slotBaseExpr + " " + bv64Int(b) + ")";
                        const beq = "(= (select " + preMemName + " " + ba + ") (select s0_mem " + sb + "))";
                        const relFa = faInsts.filter((f) => f.indexOf(ba) >= 0);
                        parts.push(makePart([...paBase, ...relFa], beq));
                        paByteEqs.push(beq);
                      }
                      parts.push(makePart([preLoadDef, ...paByteEqs], preAccEq));
                    } else {
                      const paFa = faInsts.filter((f) => f.indexOf(preLoadAddrSym) >= 0);
                      parts.push(makePart([...paBase, preLoadDef, ...paFa], preAccEq));
                    }
                    // (B) Pure array-free arithmetic: if `preStoreValSym = bvadd preLoadSym qSym` where `qSym`
                    // is the Euclidean div-by-255 quotient, prove `qSym == fold_0(end16)` first (15 ms),
                    // then `storeValSym == bvadd preLoadSym foldTotalTerm` (10 ms)!
                    const qSym = mPreAdd[2] as string;
                    const arithEq = "(= " + storeValSym + " (bvadd " + preLoadSym + " " + foldTotalTerm + "))";
                    const arithAsserts = [...finalAssertsNoRsp, roundtripEq]
                      .filter((a) => a.indexOf("(select ") < 0 && a.indexOf("(store ") < 0)
                      .map((a) => (nextPtrSub !== null ? a.split(nextPtrSub).join(end16) : a));
                    const divSumPath = pathQf.find((p) => p.indexOf("bvsub (bvshl " + qSym + " #x0000000000000008) " + qSym) >= 0 && p.startsWith("(= "));
                    const mDivSum = divSumPath !== undefined ? divSumPath.match(/^\(= (t_\d+) \(bvadd \(bvsub \(bvshl .+ (ubv_\d+)\)\)$/) : null;
                    if (mDivSum !== null) {
                      const sumBeforeDiv = mDivSum[1] as string;
                      const rSym = mDivSum[2] as string;
                      const foldEnd = "(" + info.fnName + " " + end16 + ")";
                      const sumEq255 = "(= " + sumBeforeDiv + " (bvsub (bvshl " + foldEnd + " #x0000000000000008) " + foldEnd + "))";
                      const qEqFold = "(= " + qSym + " " + foldEnd + ")";
                      // Keep ONLY the vector-accumulation chain (xmm6 + psadLo/Hi + paddq + horizontal sum -> sumBeforeDiv) for `sumEq255` (~25 ms)!
                      const sumAsserts = [
                        ...preInvQfCjs.filter((c) => c.indexOf("xmm6") >= 0 || c.indexOf(info.fnName) >= 0),
                        ...tailDefs.filter(
                          (d) =>
                            d.indexOf("(select ") < 0 &&
                            d.indexOf("(store ") < 0 &&
                            d.indexOf("tb_") < 0 &&
                            d.indexOf("rdi") < 0 &&
                            d.indexOf("rsi") < 0 &&
                            d.indexOf("rsp") < 0 &&
                            d.indexOf("r15") < 0 &&
                            d.indexOf("ubv_") < 0 &&
                            d.indexOf(storeValSym) < 0 &&
                            d.indexOf(preStoreValSym) < 0,
                        ),
                        ...halfLemmas,
                      ];
                      // Keep ONLY the Euclidean div255 constraints (`qSym`, `rSym`) + `foldEnd <= 2^48` bounds for `qEqFold` (~15 ms)!
                      const divOnlyAsserts = [
                        ...preAsserts.filter((a) => a.indexOf("s0_rsi") >= 0 && a.indexOf("s0_rdi") < 0 && a.indexOf("s0_r15") < 0),
                        ...preInvQfCjs.filter((c) => c.indexOf(info.fnName) >= 0 && c.indexOf("xmm") < 0),
                        boundLemma,
                        ...halfLemmas,
                        ...pathQf.filter((p) => p.indexOf(qSym) >= 0 || p.indexOf(rSym) >= 0),
                        sumEq255,
                      ];
                      parts.push(makePart(sumAsserts, sumEq255));
                      parts.push(makePart(divOnlyAsserts, qEqFold));
                      parts.push(
                        makePart(
                          [
                            ...arithAsserts.filter((a) => a.indexOf(storeValSym) >= 0 || a.indexOf(postLoadSym) >= 0 || a.indexOf(preStoreValSym) >= 0 || a.indexOf("ubv_") >= 0),
                            qEqFold,
                          ],
                          arithEq,
                        ),
                      );
                    } else {
                      parts.push(makePart(arithAsserts, arithEq));
                    }
                    parts.push(makePart(readbackAsserts, readbackEq));
                    parts.push(makePart([readbackEq, arithEq, preAccEq], gj));
                    return;
                  }
                }
              }
            }
          }
        }
        const partAsserts = needsRsp
          ? [...preAsserts, ...preInvQfCjs, ...tailDefs, ...pathQf, ...faInsts]
          : needsMem
            ? finalAsserts.map((a) => (nextPtrSub !== null ? a.split(nextPtrSub).join(end16) : a))
            : needsFold
              ? finalAssertsNoRsp.map((a) => (nextPtrSub !== null ? a.split(nextPtrSub).join(end16) : a))
              : [...cleanPreAsserts, ...preInvQfCjs, ...tailDefs, ...pathQf, ...faInsts];
        parts.push(makePart(partAsserts, gj));
      };
      for (let g = 0; g < qfGoalCjs.length; g++) {
        emitGoalParts(qfGoalCjs[g] as string);
      }
      return parts;
    }
  }

  // 128-byte AVX2 `4 x vpcmpeqb + 3 x vpaddb + vpsubb` (+ optional `4 x vpsadbw + vpaddq` flush)
  // fold decomposition for `0grep-count_lf_avx2` (`inv_3a`, `inv_31`, `precall_1_b5`).
  if (foldInfos.length === 1 && preInv !== null && qfGoalCjs.length > 0 && goal.indexOf("um_") < 0 && preInvQfCjs.some((c) => c.indexOf("ymm5") >= 0)) {
    const info = foldInfos[0] as FoldAxiomInfo;
    const defBySym = new Map<string, string>();
    const defOrder: string[] = [];
    for (let i = 0; i < defs.length; i++) {
      const df = defs[i] as string;
      const m = df.match(/^\(= ([A-Za-z_][A-Za-z0-9_]*) /);
      if (m !== null) {
        const sym = m[1] as string;
        defBySym.set(sym, df);
        defOrder.push(sym);
      }
    }
    // Locate `vpsubb(sl_XX_ymm5, addAll)` -> `addAll = vpaddb(add01, add23)` -> `cmp0..cmp3` -> `load0..load3`!
    let accNextSym: string | null = null;
    let ymm5Sym: string | null = null;
    let addAllSym: string | null = null;
    for (let i = 0; i < defOrder.length; i++) {
      const sym = defOrder[i] as string;
      const df = defBySym.get(sym) as string;
      const mSub = df.match(/\(bvsub \(\(_ extract 7 0\) (sl_[0-9a-f]+_ymm5)\) \(\(_ extract 7 0\) (t_\d+)\)\)\)\)$/);
      if (mSub !== null) {
        accNextSym = sym;
        ymm5Sym = mSub[1] as string;
        addAllSym = mSub[2] as string;
        break;
      }
    }
    const extractPair = (sym: string | null, op: string): [string, string] | null => {
      if (sym === null) return null;
      const df = defBySym.get(sym);
      if (df === undefined) return null;
      const m = df.match(new RegExp("\\(" + op + " \\(\\(_ extract 7 0\\) (t_\\d+)\\) \\(\\(_ extract 7 0\\) (t_\\d+)\\)\\)\\)\\)$"));
      return m !== null ? [m[1] as string, m[2] as string] : null;
    };
    const pAll = extractPair(addAllSym, "bvadd");
    const p01 = pAll !== null ? extractPair(pAll[0], "bvadd") : null;
    const p23 = pAll !== null ? extractPair(pAll[1], "bvadd") : null;
    const cmpSyms = p01 !== null && p23 !== null ? [p01[0], p01[1], p23[0], p23[1]] : null;
    const loadSyms: string[] = [];
    let nlYmmSym: string | null = null;
    let loadMemSym: string | null = null;
    let basePtrSym: string | null = null;
    const ptrAddrDefs: string[] = [];
    if (cmpSyms !== null) {
      for (let j = 0; j < 4; j++) {
        const cdf = defBySym.get(cmpSyms[j] as string);
        const mCmp = cdf !== undefined ? cdf.match(/\(ite \(= \(\(_ extract 7 0\) (sl_[0-9a-f]+_ymm\d+)\) \(\(_ extract 7 0\) (t_\d+)\)\) #xff #x00\)\)\)$/) : null;
        if (mCmp === null) break;
        if (nlYmmSym === null) nlYmmSym = mCmp[1] as string;
        const lSym = mCmp[2] as string;
        loadSyms.push(lSym);
        const ldf = defBySym.get(lSym);
        if (ldf === undefined) break;
        if (j === 0) {
          const mL0 = ldf.match(/\(select ([A-Za-z0-9_]+) ([A-Za-z0-9_]+)\)\)\)$/);
          if (mL0 !== null) {
            loadMemSym = mL0[1] as string;
            basePtrSym = mL0[2] as string;
          }
        } else {
          const mLj = ldf.match(/\(select [A-Za-z0-9_]+ (t_\d+)\)\)\)$/);
          if (mLj !== null) {
            const ad = defBySym.get(mLj[1] as string);
            if (ad !== undefined) ptrAddrDefs.push(ad);
          }
        }
      }
    }
    const callPfx = "(" + info.fnName + " ";
    let baseArg: string | null = null;
    const idxF = preInv.indexOf(callPfx);
    if (idxF >= 0) {
      const endF = findMatchingParenSmt(preInv, idxF);
      if (endF > idxF) baseArg = preInv.slice(idxF + callPfx.length, endF).trim();
    }
    const mStepByte = info.stepBody.match(/\(= \(select s0_mem [^)]+\) (#x[0-9a-f]{2})\)/);
    const stepByteLit = mStepByte !== null ? (mStepByte[1] as string) : "#x0a";
    const mCnt = info.stepBody.match(/\(bvult [^ ]+ ([^)]+)\)/);
    const countTerm = mCnt !== null ? (mCnt[1] as string) : null;
    if (
      countTerm !== null &&
      accNextSym !== null &&
      ymm5Sym !== null &&
      addAllSym !== null &&
      pAll !== null &&
      cmpSyms !== null &&
      loadSyms.length === 4 &&
      nlYmmSym !== null &&
      loadMemSym !== null &&
      basePtrSym !== null &&
      baseArg !== null
    ) {
      const parts: string[][] = [...frameParts];
      const end128 = "(bvadd " + baseArg + " #x0000000000000080)";
      const boundLemma = "(and (bvuge " + end128 + " " + baseArg + ") (bvule " + end128 + " " + countTerm + "))";
      const scalarPreInv = preInvQfCjs.filter((c) => c.indexOf("ymm") < 0 && c.indexOf("xmm") < 0 && c.indexOf("fold_") < 0 && c.indexOf("(select ") < 0);
      const scalarDefs = defs.filter(
        (d) => d.indexOf("(select ") < 0 && d.indexOf("(store ") < 0 && d.indexOf("ymm") < 0 && d.indexOf("xmm") < 0 && d.indexOf("(concat ") < 0,
      );
      // Part 0: bounds lemma `base + 128 >= base && base + 128 <= cnt`.
      parts.push(makePart([...preAsserts, ...scalarPreInv, ...scalarDefs, ...pathQf], boundLemma));
      // Part 1: stack-range lemma for `[basePtr, basePtr + 128)` -> unconditional `loadMemSym == s0_mem` on all 128 bytes.
      const memEq128: string[] = [];
      if (loadMemSym !== "s0_mem" && preInvFaForalls.length > 0) {
        const pf = preInvFaForalls[0] as { varName: string; body: string };
        const mGuard = pf.body.match(/^\(=> (\(.+?\)) \(= \(select (\w+) fa_\d+\) \(select s0_mem fa_\d+\)\)\)$/);
        if (mGuard !== null && mGuard[2] === loadMemSym) {
          const sk128 = "sk_128";
          const skAddr = "(bvadd " + basePtrSym + " " + sk128 + ")";
          const guardAtSk = substSmtSymbol(mGuard[1] as string, pf.varName, skAddr);
          parts.push(
            makePart(
              [...preAsserts, ...scalarPreInv, boundLemma],
              "(=> (bvult " + sk128 + " #x0000000000000080) " + guardAtSk + ")",
              ["(declare-const " + sk128 + " (_ BitVec 64))"],
            ),
          );
          for (let k = 0; k < 128; k++) {
            const ak = k === 0 ? basePtrSym : "(bvadd " + basePtrSym + " " + bv64Int(k) + ")";
            memEq128.push("(= (select " + loadMemSym + " " + ak + ") (select s0_mem " + ak + "))");
          }
        }
      } else if (loadMemSym !== "s0_mem" && preInvQfCjs.includes("(= " + loadMemSym + " s0_mem)")) {
        memEq128.push("(= " + loadMemSym + " s0_mem)");
      }
      const byteBit = (k: number): string => {
        const ak = k === 0 ? basePtrSym : "(bvadd " + basePtrSym + " " + bv64Int(k) + ")";
        return "(ite (= (select s0_mem " + ak + ") " + stepByteLit + ") #x0000000000000001 #x0000000000000000)";
      };
      const baseSubSp = baseArg.startsWith("(bvsub ") && baseArg.endsWith(")") ? baseArg.indexOf(" ", 7) : -1;
      const basePReg = baseSubSp > 7 ? baseArg.slice(baseSubSp + 1, baseArg.length - 1).trim() : null;
      // Parts 2..65: 64 × 2-byte fold chunks (`m = 0..63`, ~10 ms each!) so 2-lane pair lemmas eliminate
      // all `(select s0_mem ...)` terms at 8 selects per query (~140 ms) with zero bitblasting blowup.
      const foldChunkLemmas: string[] = [];
      const foldDiffTerms: string[] = [];
      for (let m = 0; m < 64; m++) {
        const sOff = m * 2;
        const sArg = sOff === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(sOff) + ")";
        const eArg = "(bvadd " + baseArg + " " + bv64Int(sOff + 2) + ")";
        const sum2 = "(bvadd " + byteBit(sOff) + " " + byteBit(sOff + 1) + ")";
        const foldSteps: string[] = [];
        for (let k = sOff; k < sOff + 2; k++) {
          const fk = k === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(k) + ")";
          let stepInst = substSmtSymbol(info.stepBody, info.stepIdx, fk);
          if (k > 0) {
            stepInst = stepInst.split("(bvadd " + fk + " #x0000000000000001)").join("(bvadd " + baseArg + " " + bv64Int(k + 1) + ")");
          }
          if (basePReg !== null) {
            const ak = k === 0 ? basePtrSym : "(bvadd " + basePtrSym + " " + bv64Int(k) + ")";
            stepInst = stepInst.split("(bvadd " + basePReg + " " + fk + ")").join(ak);
          }
          foldSteps.push(stepInst);
        }
        const fDiff = "(bvsub (" + info.fnName + " " + eArg + ") (" + info.fnName + " " + sArg + "))";
        const cLemma = "(= " + fDiff + " " + sum2 + ")";
        parts.push(makePart([boundLemma, info.baseAssert, ...foldSteps], cLemma));
        foldChunkLemmas.push(cLemma);
        foldDiffTerms.push(fDiff);
      }
      // Parts 18..49: 32 × single byte-lane lemmas (`k = 0..31`, ~20 ms each!).
      const nlInitCjs = preInvQfCjs.filter((c) => c.indexOf(nlYmmSym) >= 0);
      const laneDefs: string[] = [
        ...ptrAddrDefs,
        ...loadSyms.map((s) => defBySym.get(s) as string),
        ...cmpSyms.map((s) => defBySym.get(s) as string),
        defBySym.get(pAll[0]) as string,
        defBySym.get(pAll[1]) as string,
        defBySym.get(addAllSym) as string,
        defBySym.get(accNextSym) as string,
      ];
      const laneEqLemmas: string[] = [];
      const laneBoundLemmas: string[] = [];
      for (let k = 0; k < 32; k++) {
        const hiB = String(k * 8 + 7);
        const loB = String(k * 8);
        const extNext = "((_ extract " + hiB + " " + loB + ") " + accNextSym + ")";
        const extPrev = "((_ extract " + hiB + " " + loB + ") " + ymm5Sym + ")";
        const c4 = "(bvadd (bvadd " + byteBit(k) + " " + byteBit(k + 32) + ") (bvadd " + byteBit(k + 64) + " " + byteBit(k + 96) + "))";
        const laneInvBound = preInvQfCjs.filter((c) => c.indexOf(extPrev) >= 0 || c.indexOf("_rcx") >= 0);
        const laneMem =
          memEq128.length === 128
            ? [memEq128[k] as string, memEq128[k + 32] as string, memEq128[k + 64] as string, memEq128[k + 96] as string]
            : memEq128;
        const lEq = "(= ((_ zero_extend 56) " + extNext + ") (bvadd ((_ zero_extend 56) " + extPrev + ") " + c4 + "))";
        const lBnd = "(bvule " + extNext + " (bvadd " + extPrev + " #x04))";
        const lBoth = "(and " + lEq + " " + lBnd + ")";
        parts.push(makePart([...nlInitCjs, ...laneInvBound, ...laneMem, ...laneDefs], lBoth));
        laneEqLemmas.push(lBoth);
        laneBoundLemmas.push(lBnd);
      }
      // 16 × 2-lane pair lemmas (`p = 0..15`, ~140 ms each!) eliminating all `(select s0_mem ...)`,
      // followed by 4 × pure-BV quarter sums (`q = 0..3`, ~15 ms each, ZERO `select`!).
      const quarterLemmas: string[] = [];
      const sumRangeTerm = (vecSym: string, loK: number, hiK: number): string => {
        let s = "";
        for (let k = loK; k < hiK; k++) {
          const z = "((_ zero_extend 56) ((_ extract " + String(k * 8 + 7) + " " + String(k * 8) + ") " + vecSym + "))";
          s = s.length === 0 ? z : "(bvadd " + s + " " + z + ")";
        }
        return s;
      };
      const sum8Term = (vecSym: string, q: number): string => sumRangeTerm(vecSym, q * 8, q * 8 + 8);
      const pairLemmas: string[] = [];
      const pairFoldTerms: string[] = [];
      for (let p = 0; p < 16; p++) {
        const k0 = p * 2;
        const pNext = sumRangeTerm(accNextSym, k0, k0 + 2);
        const pPrev = sumRangeTerm(ymm5Sym, k0, k0 + 2);
        const pFolds =
          "(bvadd (bvadd " +
          (foldDiffTerms[p] as string) +
          " " +
          (foldDiffTerms[p + 16] as string) +
          ") (bvadd " +
          (foldDiffTerms[p + 32] as string) +
          " " +
          (foldDiffTerms[p + 48] as string) +
          "))";
        const pEq = "(= " + pNext + " (bvadd " + pPrev + " " + pFolds + "))";
        parts.push(
          makePart(
            [
              laneEqLemmas[k0] as string,
              laneEqLemmas[k0 + 1] as string,
              foldChunkLemmas[p] as string,
              foldChunkLemmas[p + 16] as string,
              foldChunkLemmas[p + 32] as string,
              foldChunkLemmas[p + 48] as string,
            ],
            pEq,
          ),
        );
        pairLemmas.push(pEq);
        pairFoldTerms.push(pFolds);
      }
      for (let q = 0; q < 4; q++) {
        const p0 = q * 4;
        const qNext = sum8Term(accNextSym, q);
        const qPrev = sum8Term(ymm5Sym, q);
        // Telescope the 4 consecutive 2-byte chunks in each row `j = 0..3` into an 8-byte fold difference!
        const rowDiffs: string[] = [];
        for (let j = 0; j < 4; j++) {
          const sOff = j * 32 + q * 8;
          const sA = sOff === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(sOff) + ")";
          const eA = "(bvadd " + baseArg + " " + bv64Int(sOff + 8) + ")";
          rowDiffs.push("(bvsub (" + info.fnName + " " + eA + ") (" + info.fnName + " " + sA + "))");
        }
        const qFolds =
          "(bvadd (bvadd " +
          (rowDiffs[0] as string) +
          " " +
          (rowDiffs[1] as string) +
          ") (bvadd " +
          (rowDiffs[2] as string) +
          " " +
          (rowDiffs[3] as string) +
          "))";
        const qLemma = "(= " + qNext + " (bvadd " + qPrev + " " + qFolds + "))";
        parts.push(
          makePart(
            [pairLemmas[p0] as string, pairLemmas[p0 + 1] as string, pairLemmas[p0 + 2] as string, pairLemmas[p0 + 3] as string],
            qLemma,
          ),
        );
        quarterLemmas.push(qLemma);
        void pairFoldTerms;
      }
      // Optional `4 x vpsadbw` flush detection (`t_88..t_91` -> `t_92` -> `t_93 = vpaddq(ymm6, t_92)`):
      const sadSyms: (string | null)[] = [null, null, null, null];
      let ymm7Sym: string | null = null;
      for (let i = 0; i < defOrder.length; i++) {
        const sym = defOrder[i] as string;
        const df = defBySym.get(sym) as string;
        if (df.indexOf("(ite (bvuge ((_ extract ") < 0 || df.indexOf(accNextSym) < 0) continue;
        const mS = df.match(/\(ite \(bvuge \(\(_ extract (\d+) (\d+)\) t_\d+\) \(\(_ extract \1 \2\) (sl_[0-9a-f]+_ymm\d+)\)\)/);
        if (mS !== null) {
          const loBit = Number(mS[2]);
          const qIdx = loBit === 0 ? 0 : loBit === 64 ? 1 : loBit === 128 ? 2 : loBit === 192 ? 3 : -1;
          if (qIdx >= 0) {
            sadSyms[qIdx] = sym;
            ymm7Sym = mS[3] as string;
          }
        }
      }
      const sadLemmas: string[] = [];
      let sadVecSym: string | null = null;
      let qAccNextSym: string | null = null;
      if (sadSyms[0] !== null && sadSyms[1] !== null && sadSyms[2] !== null && sadSyms[3] !== null && ymm7Sym !== null) {
        const zeroInitCjs = preInvQfCjs.filter((c) => c.indexOf(ymm7Sym as string) >= 0);
        for (let q = 0; q < 4; q++) {
          const sSym = sadSyms[q] as string;
          const sLemma = "(= ((_ zero_extend 48) " + sSym + ") " + sum8Term(accNextSym, q) + ")";
          parts.push(makePart([...zeroInitCjs, defBySym.get(sSym) as string], sLemma));
          sadLemmas.push(sLemma);
        }
        for (let i = 0; i < defOrder.length; i++) {
          const sym = defOrder[i] as string;
          const df = defBySym.get(sym) as string;
          if (df.indexOf("((_ zero_extend 48) " + (sadSyms[0] as string) + ")") >= 0) {
            sadVecSym = sym;
          } else if (sadVecSym !== null && df.indexOf("((_ extract 63 0) " + sadVecSym + ")") >= 0) {
            qAccNextSym = sym;
          }
        }
      }
      // Rewrite `(bvsub t_next pReg)` -> `end128` for syntactic `fold_0` matching!
      let nextPtrSub: string | null = null;
      if (baseArg.startsWith("(bvsub ") && baseArg.endsWith(")")) {
        const sp = baseArg.indexOf(" ", 7);
        if (sp > 7) {
          const bReg = baseArg.slice(7, sp).trim();
          const pReg = baseArg.slice(sp + 1, baseArg.length - 1).trim();
          for (const [aSym, aDef] of defBySym.entries()) {
            if (aDef === "(= " + aSym + " (bvadd " + bReg + " #x0000000000000080))") {
              nextPtrSub = "(bvsub " + aSym + " " + pReg + ")";
              break;
            }
          }
        }
      }
      // Prove 1 pure-BV total sum lemma (`~15 ms`): `sum(ymm5') == sum(ymm5) + (fold(end128) - fold(base))` (or `sum(ymm6') == fold(end128)` on flush)!
      const ymm5SumNext =
        "(bvadd (bvadd " +
        sum8Term(accNextSym, 0) +
        " " +
        sum8Term(accNextSym, 1) +
        ") (bvadd " +
        sum8Term(accNextSym, 2) +
        " " +
        sum8Term(accNextSym, 3) +
        "))";
      const ymm5SumPrev =
        "(bvadd (bvadd " +
        sum8Term(ymm5Sym, 0) +
        " " +
        sum8Term(ymm5Sym, 1) +
        ") (bvadd " +
        sum8Term(ymm5Sym, 2) +
        " " +
        sum8Term(ymm5Sym, 3) +
        "))";
      const totalYmm5Lemma =
        "(= " + ymm5SumNext + " (bvadd " + ymm5SumPrev + " (bvsub (" + info.fnName + " " + end128 + ") (" + info.fnName + " " + baseArg + "))))";
      parts.push(makePart(quarterLemmas, totalYmm5Lemma));
      const extraFlushLemmas: string[] = [totalYmm5Lemma];
      if (sadVecSym !== null && qAccNextSym !== null) {
        const qSumNext =
          "(bvadd (bvadd ((_ extract 63 0) " +
          qAccNextSym +
          ") ((_ extract 127 64) " +
          qAccNextSym +
          ")) (bvadd ((_ extract 191 128) " +
          qAccNextSym +
          ") ((_ extract 255 192) " +
          qAccNextSym +
          ")))";
        const mYmm6 = (defBySym.get(qAccNextSym) as string).match(/\(bvadd \(\(_ extract 63 0\) (sl_[0-9a-f]+_ymm6)\)/);
        const ymm6Sym = mYmm6 !== null ? (mYmm6[1] as string) : "sl_3a_ymm6";
        const qSumPrev =
          "(bvadd (bvadd ((_ extract 63 0) " +
          ymm6Sym +
          ") ((_ extract 127 64) " +
          ymm6Sym +
          ")) (bvadd ((_ extract 191 128) " +
          ymm6Sym +
          ") ((_ extract 255 192) " +
          ymm6Sym +
          ")))";
        // Eliminate `sum8Term(accNext)` via `sadLemmas[q]` (`zext48(sad_q) == sum8Term(accNext, q)`),
        // keeping every step to <= 8 terms (~12 ms each!).
        const zSad = (q: number): string => "((_ zero_extend 48) " + (sadSyms[q] as string) + ")";
        const sadQuarterLemmas: string[] = [];
        for (let q = 0; q < 4; q++) {
          const rowDiffs: string[] = [];
          for (let j = 0; j < 4; j++) {
            const sOff = j * 32 + q * 8;
            const sA = sOff === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(sOff) + ")";
            const eA = "(bvadd " + baseArg + " " + bv64Int(sOff + 8) + ")";
            rowDiffs.push("(bvsub (" + info.fnName + " " + eA + ") (" + info.fnName + " " + sA + "))");
          }
          const qFolds =
            "(bvadd (bvadd " +
            (rowDiffs[0] as string) +
            " " +
            (rowDiffs[1] as string) +
            ") (bvadd " +
            (rowDiffs[2] as string) +
            " " +
            (rowDiffs[3] as string) +
            "))";
          const sqL = "(= " + zSad(q) + " (bvadd " + sum8Term(ymm5Sym, q) + " " + qFolds + "))";
          parts.push(makePart([sadLemmas[q] as string, quarterLemmas[q] as string], sqL));
          sadQuarterLemmas.push(sqL);
        }
        const sadSum4 = "(bvadd (bvadd " + zSad(0) + " " + zSad(1) + ") (bvadd " + zSad(2) + " " + zSad(3) + "))";
        const sadTotalL =
          "(= " + sadSum4 + " (bvadd " + ymm5SumPrev + " (bvsub (" + info.fnName + " " + end128 + ") (" + info.fnName + " " + baseArg + "))))";
        parts.push(makePart(sadQuarterLemmas, sadTotalL));
        const qAddSadL = "(= " + qSumNext + " (bvadd " + qSumPrev + " " + sadSum4 + "))";
        parts.push(makePart([defBySym.get(sadVecSym) as string, defBySym.get(qAccNextSym) as string], qAddSadL));
        const qFlushLemma = "(= " + qSumNext + " (" + info.fnName + " " + end128 + "))";
        const ymm6Inv = preInvQfCjs.filter((c) => c.indexOf("ymm6") >= 0);
        parts.push(makePart([...ymm6Inv, sadTotalL, qAddSadL], qFlushLemma));
        extraFlushLemmas.push(sadTotalL, qAddSadL, qFlushLemma);
      }
      // Discharge every QF goal conjunct cleanly with zero heavy 256-bit `vpcmpeqb`/`vpaddb` defs!
      const dropSet = new Set<string>([...loadSyms, ...cmpSyms, pAll[0], pAll[1], addAllSym, accNextSym]);
      for (let q = 0; q < 4; q++) if (sadSyms[q] !== null) dropSet.add(sadSyms[q] as string);
      const tailDefs = defs.filter((d) => {
        const m = d.match(/^\(= ([A-Za-z_][A-Za-z0-9_]*) /);
        return m === null || !dropSet.has(m[1] as string);
      });
      const faInstLines: string[] = [];
      pushSelectInsts(faInstLines, tailDefs.join("\n") + "\n" + pathQf.join("\n") + "\n" + qfGoalCjs.join("\n"), allFaForalls);
      const faInsts = faInstLines.map((l) => l.slice(8, -1));
      const cleanPre = preAsserts.filter((a) => a.indexOf("s0_rsp") < 0);
      const splitTopEqA = (s: string): { lhs: string; rhs: string } | null => {
        if (!s.startsWith("(= ") || !s.endsWith(")")) return null;
        let i = 3;
        const lhsEnd = s.charCodeAt(i) === 40 ? findMatchingParenSmt(s, i) : s.indexOf(" ", i) - 1;
        if (lhsEnd < 0 || lhsEnd + 2 >= s.length - 1) return null;
        return { lhs: s.slice(i, lhsEnd + 1).trim(), rhs: s.slice(lhsEnd + 2, s.length - 1).trim() };
      };
      for (let g = 0; g < qfGoalCjs.length; g++) {
        let gj = qfGoalCjs[g] as string;
        if (nextPtrSub !== null && gj.indexOf(info.fnName) >= 0) gj = gj.split(nextPtrSub).join(end128);
        // Fast path for byte-lane upper-bound conjuncts `(bvule ((_ zero_extend 56) ((_ extract 8k+7 8k) t_65)) ...)` -> 5 ms!
        const mLaneBnd = gj.match(/^\(bvule (?:\(\(_ zero_extend 56\) )?\(\(_ extract (\d+) (\d+)\) (t_\d+)\)/);
        if (mLaneBnd !== null && mLaneBnd[3] === accNextSym) {
          const kIdx = Number(mLaneBnd[2]) / 8;
          if (Number.isInteger(kIdx) && kIdx >= 0 && kIdx < 32) {
            const extPrev = "((_ extract " + String(kIdx * 8 + 7) + " " + String(kIdx * 8) + ") " + ymm5Sym + ")";
            const bndAsserts = [
              ...preInvQfCjs.filter((c) => c.indexOf(extPrev) >= 0 || c.indexOf("_rcx") >= 0),
              ...scalarDefs.filter((d) => d.indexOf("rcx") >= 0 || d.indexOf("t_81") >= 0 || d.indexOf("t_82") >= 0 || d.indexOf("t_83") >= 0),
              ...pathQf,
              laneBoundLemmas[kIdx] as string,
            ];
            parts.push(makePart(bndAsserts, gj));
            continue;
          }
        }
        // Fast path for `precall_1_b5` stored-slot equality `(= (concat ... (select tm_183 ...)) (bvadd <s0_slot> (fold_0 end128)))`:
        const eqTm = gj.indexOf("(select tm_") >= 0 ? splitTopEqA(gj) : null;
        if (eqTm !== null && eqTm.lhs.indexOf("(select tm_") >= 0 && qAccNextSym !== null) {
          const mTm = eqTm.lhs.match(/\(select (tm_\d+) /);
          const tmDef = mTm !== null ? defBySym.get(mTm[1] as string) : undefined;
          const mTmSt = tmDef !== undefined ? tmDef.match(/\(store ([A-Za-z0-9_]+) (t_\d+) \(\(_ extract 7 0\) (t_\d+)\)\)/) : null;
          const mRhs = eqTm.rhs.match(/^\(bvadd (\(.+\)) (\([^ ]+ .+\))\)$/);
          if (tmDef !== undefined && mTmSt !== null && mRhs !== null) {
            const storeAddrDef = defBySym.get(mTmSt[2] as string);
            const storeValSym = mTmSt[3] as string;
            const storeValDef = defBySym.get(storeValSym);
            const mAdd = storeValDef !== undefined ? storeValDef.match(/^\(= t_\d+ \(bvadd (t_\d+) (t_\d+)\)\)$/) : null;
            if (mAdd !== null) {
              const preLoadSym = mAdd[1] as string;
              const sumSym = mAdd[2] as string;
              const preLoadDef = defBySym.get(preLoadSym);
              const mPreL = preLoadDef !== undefined ? preLoadDef.match(/\(select (sl_[0-9a-f]+_mem|s0_mem) (t_\d+)\)\)\)$/) : null;
              if (preLoadDef !== undefined && mPreL !== null) {
                const preMemNm = mPreL[1] as string;
                const preAddrSym = mPreL[2] as string;
                const preAddrDef = defBySym.get(preAddrSym);
                const preSlotConcat = mRhs[1] as string;
                const foldTerm = mRhs[2] as string;
                const regEqs = preInvQfCjs.filter((c) => /^\(= sl_[0-9a-f]+_r\w+ s0_r\w+\)$/.test(c));
                // (1) `preLoadSym == preSlotConcat` via 8 byte equalities (~100 ms)
                const preAccEq = "(= " + preLoadSym + " " + preSlotConcat + ")";
                const lastS = preSlotConcat.lastIndexOf("(select s0_mem ");
                let sBase: string | null = null;
                if (lastS >= 0) {
                  const st = lastS + 15;
                  const ed = preSlotConcat.charCodeAt(st) === 40 ? findMatchingParenSmt(preSlotConcat, st) : preSlotConcat.indexOf(")", st) - 1;
                  if (ed > st) sBase = preSlotConcat.slice(st, ed + 1);
                }
                if (sBase !== null) {
                  const pBase: string[] = [...preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0), ...scalarPreInv];
                  if (preAddrDef !== undefined) pBase.push(preAddrDef);
                  const bEqs: string[] = [];
                  for (let b = 0; b < 8; b++) {
                    const ba = b === 0 ? preAddrSym : "(bvadd " + preAddrSym + " " + bv64Int(b) + ")";
                    const sb = b === 0 ? sBase : "(bvadd " + sBase + " " + bv64Int(b) + ")";
                    const beq = "(= (select " + preMemNm + " " + ba + ") (select s0_mem " + sb + "))";
                    const relFa = faInsts.filter((f) => f.indexOf(ba) >= 0);
                    parts.push(makePart([...pBase, ...relFa], beq));
                    bEqs.push(beq);
                  }
                  parts.push(makePart([preLoadDef, ...bEqs], preAccEq));
                  // (2) Pure-BV horizontal sum: `sumSym == foldTerm` (~15 ms)
                  const sumEq = "(= " + sumSym + " " + foldTerm + ")";
                  const hDefs = tailDefs.filter((d) => d.indexOf("(select ") < 0 && d.indexOf("(store ") < 0 && d.indexOf("tb_") < 0);
                  parts.push(makePart([...extraFlushLemmas, ...hDefs], sumEq));
                  // (3) Readback `eqTm.lhs == storeValSym` (~5 ms)
                  const rbEq = "(= " + eqTm.lhs + " " + storeValSym + ")";
                  parts.push(makePart(storeAddrDef !== undefined ? [tmDef, storeAddrDef, ...regEqs] : [tmDef, ...regEqs], rbEq));
                  // (4) Transitivity (~5 ms)
                  parts.push(makePart([rbEq, storeValDef as string, preAccEq, sumEq], gj));
                  continue;
                }
              }
            }
          }
        }
        const needsRsp = gj.indexOf("rsp") >= 0;
        const needsYmm = gj.indexOf("ymm") >= 0 || gj.indexOf(accNextSym) >= 0 || (qAccNextSym !== null && gj.indexOf(qAccNextSym) >= 0) || gj.indexOf(info.fnName) >= 0;
        const pAsserts = needsRsp
          ? [
              ...preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0),
              ...scalarPreInv,
              ...scalarDefs,
              ...tailDefs.filter((d) => d.indexOf("(store ") >= 0),
              ...faInsts.filter((f) => f.indexOf("rsp") >= 0),
            ]
          : needsYmm
            ? [...cleanPre, ...preInvQfCjs.filter((c) => c.indexOf("(select ") < 0), ...tailDefs.filter((d) => d.indexOf("(select ") < 0 && d.indexOf("(store ") < 0), ...pathQf, boundLemma, ...extraFlushLemmas, ...sadLemmas]
            : [...cleanPre, ...scalarPreInv, ...scalarDefs, ...pathQf];
        parts.push(makePart(pAsserts, gj));
      }
      return parts;
    }
  }

  // General fold VC with `fa_` stack frames (e.g. `vc_entry_1_ret`, `vc_loop_20_precall_0_64`, `vc_loop_20_0_ret`):
  if (frameParts.length === 0 && allFaForalls.length === 0) return null;
  const parts: string[][] = [...frameParts];
  if (qfGoalCjs.length > 0) {
    const qfGoal = qfGoalCjs.length === 1 ? (qfGoalCjs[0] as string) : "(and " + qfGoalCjs.join(" ") + ")";
    const scanText = preInvQfCjs.join(" ") + " " + pathQf.join(" ") + " " + qfGoal;
    const foldInsts: string[] = [];
    for (let f = 0; f < foldInfos.length; f++) {
      const info = foldInfos[f] as FoldAxiomInfo;
      foldInsts.push(info.baseAssert);
      const callPfx = "(" + info.fnName + " ";
      const seen = new Set<string>();
      let pos = 0;
      while (pos < scanText.length && seen.size < 16) {
        const idx = scanText.indexOf(callPfx, pos);
        if (idx < 0) break;
        const end = findMatchingParenSmt(scanText, idx);
        if (end < 0) break;
        const arg = scanText.slice(idx + callPfx.length, end).trim();
        if (arg.length > 0 && !seen.has(arg)) {
          seen.add(arg);
          foldInsts.push("(let ((" + info.stepIdx + " " + arg + ")) " + info.stepBody + ")");
        }
        pos = idx + callPfx.length;
      }
    }
    const faInstLines: string[] = [];
    pushSelectInsts(faInstLines, qfGoal + "\n" + pathQf.join("\n") + "\n" + defs.join("\n"), allFaForalls);
    const faInsts = faInstLines.map((l) => l.slice(8, -1));
    const genDefBySym = new Map<string, string>();
    for (let di = 0; di < defs.length; di++) {
      const df = defs[di] as string;
      const md = df.match(/^\(= ([A-Za-z_][A-Za-z0-9_]*) /);
      if (md !== null) genDefBySym.set(md[1] as string, df);
    }
    const baseAsserts = [...preAsserts, ...preInvQfCjs, ...foldInsts, ...defs, ...pathQf, ...faInsts];
    for (let g = 0; g < qfGoalCjs.length; g++) {
      const gj = qfGoalCjs[g] as string;
      const mRetByte = gj.match(/^\(= \(select (tm_\d+|um_\d+) (.+?)\) \(select s0_mem \2\)\)$/);
      if (mRetByte !== null && gj.indexOf("rsp") >= 0) {
        const byteAddr = mRetByte[2] as string;
        const memChainDefs = defs.filter(
          (d) =>
            d.indexOf("(store ") >= 0 ||
            (d.indexOf("(bvadd ") >= 0 && d.indexOf("r15") >= 0) ||
            (d.indexOf("(bvsub ") >= 0 && d.indexOf("rsp") >= 0),
        );
        const rspPre = preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0);
        const rspInv = preInvQfCjs.filter((c) => c.indexOf("xmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("fold_") < 0 && c.indexOf("select ") < 0);
        const relFa = faInsts.filter((f) => f.indexOf(byteAddr) >= 0);
        const relFaDefs: string[] = [];
        const seenRelDef = new Set<string>(memChainDefs);
        const qSyms: string[] = [];
        const relToks = relFa.join("\n").match(/\bt_\d+\b/g);
        if (relToks !== null) {
          for (let ti = 0; ti < relToks.length; ti++) qSyms.push(relToks[ti] as string);
        }
        while (qSyms.length > 0) {
          const sym = qSyms.pop() as string;
          const df = genDefBySym.get(sym);
          if (df === undefined || seenRelDef.has(df)) continue;
          seenRelDef.add(df);
          relFaDefs.push(df);
          const subToks = df.match(/\bt_\d+\b/g);
          if (subToks !== null) {
            for (let ti = 0; ti < subToks.length; ti++) qSyms.push(subToks[ti] as string);
          }
        }
        parts.push(makePart([...rspPre, ...rspInv, ...memChainDefs, ...relFaDefs, ...relFa], gj));
        continue;
      }
      const splitTopEqGen = (s: string): { lhs: string; rhs: string } | null => {
        if (!s.startsWith("(= ") || !s.endsWith(")")) return null;
        let i = 3;
        let lhsEnd = -1;
        if (s.charCodeAt(i) === 40) lhsEnd = findMatchingParenSmt(s, i);
        else {
          const sp = s.indexOf(" ", i);
          lhsEnd = sp > i ? sp - 1 : -1;
        }
        if (lhsEnd < 0 || lhsEnd + 2 >= s.length - 1) return null;
        return { lhs: s.slice(i, lhsEnd + 1).trim(), rhs: s.slice(lhsEnd + 2, s.length - 1).trim() };
      };
      // Fast path 1b: tail-call postcondition readback (`um_post[r15+16] == um_callee[r15+16] == pre[r15+16] + fold_0(len)`)
      // where `pathQf` already asserts the callee's postcondition on `um_callee` and `faInsts` link `um_post == um_callee`.
      const eqUmSlot = gj.indexOf("(select um_") >= 0 ? splitTopEqGen(gj) : null;
      if (eqUmSlot !== null && eqUmSlot.lhs.indexOf("(select um_") >= 0) {
        const mUm = eqUmSlot.lhs.match(/\(select (um_\d+) /);
        const postUm = mUm !== null ? (mUm[1] as string) : null;
        const calleePostEq = pathQf.find((p) => p.indexOf("(select um_") >= 0 && p.endsWith(" " + eqUmSlot.rhs + ")"));
        if (postUm !== null && calleePostEq !== undefined) {
          const mCalUm = calleePostEq.match(/\(select (um_\d+) /);
          const calUm = mCalUm !== null ? (mCalUm[1] as string) : null;
          if (calUm !== null && calUm !== postUm) {
            const umBase: string[] = [
              ...preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0),
              ...preInvQfCjs.filter((c) => c.indexOf("xmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("fold_") < 0 && c.indexOf("(select ") < 0),
            ];
            const lastSelU = eqUmSlot.lhs.lastIndexOf("(select " + postUm + " ");
            let baseU: string | null = null;
            if (lastSelU >= 0) {
              const aSt = lastSelU + 9 + postUm.length;
              const aEd = eqUmSlot.lhs.charCodeAt(aSt) === 40 ? findMatchingParenSmt(eqUmSlot.lhs, aSt) : eqUmSlot.lhs.indexOf(")", aSt) - 1;
              if (aEd > aSt) baseU = eqUmSlot.lhs.slice(aSt, aEd + 1);
            }
            if (baseU !== null) {
              const bEqs: string[] = [];
              for (let b = 0; b < 8; b++) {
                const ba = b === 0 ? baseU : "(bvadd " + baseU + " " + bv64Int(b) + ")";
                const beq = "(= (select " + postUm + " " + ba + ") (select " + calUm + " " + ba + "))";
                const relFa = faInsts.filter((f) => f.indexOf(postUm) >= 0 && f.indexOf(ba) >= 0);
                parts.push(makePart([...umBase, ...relFa], beq));
                bEqs.push(beq);
              }
              parts.push(makePart([calleePostEq, ...bEqs], gj));
              continue;
            }
          }
        }
      }
      const eqSlotGen = gj.indexOf("(select tm_") >= 0 ? splitTopEqGen(gj) : null;
      if (eqSlotGen !== null && eqSlotGen.lhs.indexOf("(select tm_") >= 0) {
        const lhsConcat = eqSlotGen.lhs;
        const rhsExpr = eqSlotGen.rhs;
        const mTm = lhsConcat.match(/\(select (tm_\d+) /);
        const tmDef = mTm !== null ? genDefBySym.get(mTm[1] as string) : undefined;
        const mTmStore =
          tmDef !== undefined
            ? tmDef.match(/\(store ([A-Za-z_][A-Za-z0-9_]*) (t_\d+) \(\(_ extract 7 0\) (t_\d+)\)\)/)
            : null;
        if (tmDef !== undefined && mTmStore !== null && (mTmStore[1] as string).startsWith("um_")) {
          const storeAddrSym = mTmStore[2] as string;
          const storeValSym = mTmStore[3] as string;
          const storeAddrDef = genDefBySym.get(storeAddrSym);
          const storeValDef = genDefBySym.get(storeValSym);
          const mAdd = storeValDef !== undefined ? storeValDef.match(/^\(= t_\d+ \(bvadd (t_\d+) (ubv_\d+)\)\)$/) : null;
          let preStoreDef: string | null = null;
          let preStoreAddrSym: string | null = null;
          let preStoreValSym: string | null = null;
          let pushStoreDef: string | null = null;
          for (let di = 0; di < defs.length; di++) {
            const td = defs[di] as string;
            if (td === tmDef) continue;
            if (/^\(= tm_\d+ \(store .+ \(bvsub [A-Za-z0-9_]+ #x0000000000000008\) \(\(_ extract 7 0\) ra_\d+\)\)/.test(td)) {
              pushStoreDef = td;
              continue;
            }
            const mPre = td.match(/^\(= tm_\d+ \(store .+ (t_\d+) \(\(_ extract 7 0\) (t_\d+)\)\)/);
            if (mPre !== null) {
              preStoreDef = td;
              preStoreAddrSym = mPre[1] as string;
              preStoreValSym = mPre[2] as string;
            }
          }
          if (mAdd !== null && preStoreDef !== null && preStoreAddrSym !== null && preStoreValSym !== null && pushStoreDef !== null) {
            const postLoadSym = mAdd[1] as string;
            const postLoadDef = genDefBySym.get(postLoadSym);
            const mLoadAddr = postLoadDef !== undefined ? postLoadDef.match(/\(select um_\d+ (t_\d+)\)\)\)$/) : null;
            const mRhsAdd = rhsExpr.match(/^\(bvadd (\(.+\)) (\([^ ]+ [^\)]+\))\)$/);
            if (postLoadDef !== undefined && mLoadAddr !== null && mRhsAdd !== null) {
              const prevMemGen = mTmStore[1] as string;
              const loadAddrSym = mLoadAddr[1] as string;
              const loadAddrDef = genDefBySym.get(loadAddrSym);
              const preAddrDef = genDefBySym.get(preStoreAddrSym);
              const preSlotConcat = mRhsAdd[1] as string;
              const foldTotalTerm = mRhsAdd[2] as string;
              const roundtripEq = "(= " + postLoadSym + " " + preStoreValSym + ")";
              const rtBase: string[] = [
                ...preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0),
                preStoreDef,
                pushStoreDef,
              ];
              if (loadAddrDef !== undefined) rtBase.push(loadAddrDef);
              if (preAddrDef !== undefined) rtBase.push(preAddrDef);
              const byteEqs: string[] = [];
              for (let b = 0; b < 8; b++) {
                const ba = b === 0 ? loadAddrSym : "(bvadd " + loadAddrSym + " " + bv64Int(b) + ")";
                const beq = "(= (select " + prevMemGen + " " + ba + ") ((_ extract " + String(b * 8 + 7) + " " + String(b * 8) + ") " + preStoreValSym + "))";
                const relFa = faInsts.filter((f) => f.indexOf(ba) >= 0);
                parts.push(makePart([...rtBase, ...relFa], beq));
                byteEqs.push(beq);
              }
              parts.push(makePart([postLoadDef, ...byteEqs], roundtripEq));
              const preStoreValDef = genDefBySym.get(preStoreValSym);
              const mPreAdd = preStoreValDef !== undefined ? preStoreValDef.match(/^\(= t_\d+ \(bvadd (t_\d+) ([A-Za-z0-9_]+)\)\)$/) : null;
              if (mPreAdd !== null) {
                const preLoadSym = mPreAdd[1] as string;
                const preLoadDef = genDefBySym.get(preLoadSym);
                const mPreLoadAddr = preLoadDef !== undefined ? preLoadDef.match(/\(select s0_mem (t_\d+)\)\)\)$/) : null;
                if (preLoadDef !== undefined && mPreLoadAddr !== null) {
                  const preLoadAddrDef = genDefBySym.get(mPreLoadAddr[1] as string);
                  // (P1) `preLoadSym == preSlotConcat` (from `t_31` def + `t_30 == s0_r15 + 16`, 5 ms).
                  const preAccEq = "(= " + preLoadSym + " " + preSlotConcat + ")";
                  const paAsserts: string[] = preLoadAddrDef !== undefined ? [preLoadDef, preLoadAddrDef] : [preLoadDef];
                  parts.push(makePart(paAsserts, preAccEq));
                  // (B) Pure array-free arithmetic (`15 ms`): `storeValSym == bvadd preLoadSym foldTotalTerm`!
                  const arithAsserts = [...baseAsserts, roundtripEq].filter(
                    (a) => a.indexOf("(select ") < 0 && a.indexOf("(store ") < 0 && a.indexOf("s0_rsp") < 0,
                  );
                  const arithEq = "(= " + storeValSym + " (bvadd " + preLoadSym + " " + foldTotalTerm + "))";
                  const readbackEq = "(= " + lhsConcat + " " + storeValSym + ")";
                  const readbackAsserts = storeAddrDef !== undefined ? [tmDef, storeAddrDef] : [tmDef];
                  parts.push(makePart(arithAsserts, arithEq));
                  parts.push(makePart(readbackAsserts, readbackEq));
                  parts.push(makePart([readbackEq, arithEq, preAccEq], gj));
                  continue;
                }
              }
            }
          }
        }
      }
      if (
        gj.indexOf("(select ") < 0 &&
        gj.indexOf("fold_") < 0 &&
        gj.indexOf("xmm") < 0 &&
        gj.indexOf("ymm") < 0 &&
        gj.indexOf("zmm") < 0 &&
        gj.indexOf("ubv_") < 0
      ) {
        const scalarAsserts = [
          ...preAsserts.filter((a) => a.indexOf("#x0a0a0a0a") < 0),
          ...preInvQfCjs.filter((c) => c.indexOf("xmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("zmm") < 0 && c.indexOf("fold_") < 0 && c.indexOf("(select ") < 0),
          ...defs.filter(
            (d) =>
              d.indexOf("xmm") < 0 &&
              d.indexOf("ymm") < 0 &&
              d.indexOf("zmm") < 0 &&
              d.indexOf("(select ") < 0 &&
              d.indexOf("(store ") < 0 &&
              d.indexOf("(concat ") < 0 &&
              d.indexOf("ubv_") < 0 &&
              d.indexOf("(ite (bvuge ") < 0,
          ),
          ...pathQf.filter((p) => p.indexOf("ubv_") < 0 && p.indexOf("fold_") < 0 && p.indexOf("xmm") < 0 && p.indexOf("ymm") < 0),
        ];
        parts.push(makePart(scalarAsserts, gj));
      } else {
        parts.push(makePart(baseAsserts, gj));
      }
    }
  }
  return parts.length > 0 ? parts : null;
}

function buildFoldQfWeakeningLines(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  foldInfos: readonly FoldAxiomInfo[],
  preInv: string | null,
  defs: readonly string[],
  path: readonly string[],
  goal: string,
): string[] | null {
  if (foldInfos.length === 0) return null;
  if (goal.indexOf("(forall ") >= 0 || goal.indexOf("(exists ") >= 0) return null;
  if (preInv !== null && (preInv.indexOf("(forall ") >= 0 || preInv.indexOf("(exists ") >= 0)) return null;
  for (let i = 0; i < preAsserts.length; i++) {
    const a = preAsserts[i] as string;
    if (a.indexOf("(forall ") >= 0 || a.indexOf("(exists ") >= 0) return null;
  }
  const lines: string[] = [];
  let totalChars = 0;
  const pushBounded = (line: string): boolean => {
    totalChars += line.length + 1;
    if (totalChars > MAX_VC_CHARS) return false;
    lines.push(line);
    return true;
  };
  for (let i = 0; i < headerDecls.length; i++) {
    if (!pushBounded(headerDecls[i] as string)) return null;
  }
  for (let i = 0; i < preAsserts.length; i++) {
    if (!pushBounded("(assert " + (preAsserts[i] as string) + ")")) return null;
  }
  const scanText = (preInv ?? "") + " " + goal;
  for (let f = 0; f < foldInfos.length; f++) {
    const info = foldInfos[f] as FoldAxiomInfo;
    if (!pushBounded("(assert " + info.baseAssert + ")")) return null;
    const callPfx = "(" + info.fnName + " ";
    const args: string[] = [];
    const seen = new Set<string>();
    let pos = 0;
    while (pos < scanText.length && args.length < 16) {
      const idx = scanText.indexOf(callPfx, pos);
      if (idx < 0) break;
      const end = findMatchingParenSmt(scanText, idx);
      if (end < 0) break;
      const arg = scanText.slice(idx + callPfx.length, end).trim();
      if (arg.length > 0 && !seen.has(arg)) {
        seen.add(arg);
        args.push(arg);
      }
      pos = idx + callPfx.length;
    }
    // Expand stride-K SIMD pointer advances (`(= t_next (bvadd ptr #xK))` for 1 < K <= 128)
    // so `fold(ptr - p)` chains smoothly through `fold(ptr - p + 1) ... fold(ptr - p + K)`.
    const strideByBase = new Map<string, number>();
    for (let d = 0; d < defs.length; d++) {
      const def = defs[d] as string;
      const mStride = def.match(/^\(= ([A-Za-z_][A-Za-z0-9_]*) \(bvadd ([A-Za-z_][A-Za-z0-9_]*) #x([0-9a-f]{16})\)\)$/);
      if (mStride !== null) {
        const baseSym = mStride[2] as string;
        const hexK = mStride[3] as string;
        if (hexK.startsWith("00000000000000")) {
          const k = parseInt(hexK.slice(14), 16);
          if (k > 1 && k <= 128) {
            const prev = strideByBase.get(baseSym) ?? 0;
            if (k > prev) strideByBase.set(baseSym, k);
          }
        }
      }
    }
    const baseArgs = [...args];
    for (let b = 0; b < baseArgs.length; b++) {
      const baseArg = baseArgs[b] as string;
      let maxK = 0;
      for (const [sym, k] of strideByBase.entries()) {
        if (baseArg.indexOf(sym) >= 0 && k > maxK) maxK = k;
      }
      for (let step = 1; step < maxK; step++) {
        const stepArg = "(bvadd " + baseArg + " " + bv64Int(step) + ")";
        if (!seen.has(stepArg)) {
          seen.add(stepArg);
          args.push(stepArg);
        }
      }
    }
    for (let j = 0; j < args.length; j++) {
      const arg = args[j] as string;
      const instLen = "(assert (let ((".length + info.stepIdx.length + 1 + arg.length + ")) ".length + info.stepBody.length + "))".length;
      if (totalChars + instLen + 1 > MAX_VC_CHARS) return null;
      if (!pushBounded("(assert (let ((" + info.stepIdx + " " + arg + ")) " + info.stepBody + "))")) return null;
    }
  }
  if (preInv !== null && !pushBounded("(assert " + preInv + ")")) return null;
  for (let i = 0; i < defs.length; i++) {
    if (!pushBounded("(assert " + (defs[i] as string) + ")")) return null;
  }
  for (let i = 0; i < path.length; i++) {
    if (!pushBounded("(assert " + (path[i] as string) + ")")) return null;
  }
  if (!pushBounded("(assert (not " + goal + "))")) return null;
  if (!pushBounded("(check-sat)")) return null;
  return lines;
}

function splitTopAnds(expr: string): string[] {
  const s = expr.trim();
  if (!s.startsWith("(and ") || !s.endsWith(")")) return [s];
  const out: string[] = [];
  let pos = 5;
  const end = s.length - 1;
  while (pos < end) {
    while (pos < end && s.charCodeAt(pos) <= 0x20) pos += 1;
    if (pos >= end) break;
    let tokEnd: number;
    if (s.charCodeAt(pos) === 0x28) {
      tokEnd = findMatchingParenSmt(s, pos);
      if (tokEnd < 0 || tokEnd >= end) return [s];
      tokEnd += 1;
    } else {
      tokEnd = pos;
      while (tokEnd < end && s.charCodeAt(tokEnd) > 0x20) tokEnd += 1;
    }
    const sub = s.slice(pos, tokEnd);
    const flat = splitTopAnds(sub);
    for (let i = 0; i < flat.length; i++) out.push(flat[i] as string);
    pos = tokEnd;
  }
  return out.length > 0 ? out : [s];
}

function substSmtSymbol(expr: string, sym: string, repl: string): string {
  const isIdentChar = (c: number): boolean =>
    (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f;
  let out = "";
  let pos = 0;
  const n = expr.length;
  const sn = sym.length;
  while (pos < n) {
    const idx = expr.indexOf(sym, pos);
    if (idx < 0) {
      out += expr.slice(pos);
      break;
    }
    const beforeOk = idx === 0 || !isIdentChar(expr.charCodeAt(idx - 1));
    const afterOk = idx + sn === n || !isIdentChar(expr.charCodeAt(idx + sn));
    if (beforeOk && afterOk) {
      out += expr.slice(pos, idx) + repl;
      pos = idx + sn;
    } else {
      out += expr.slice(pos, idx + 1);
      pos = idx + 1;
    }
  }
  return out;
}

function parseQuantBv64At(s: string, startIdx: number): { kind: "forall" | "exists"; varName: string; body: string; endIdx: number } | null {
  const isForall = s.startsWith("(forall ((", startIdx);
  const isExists = !isForall && s.startsWith("(exists ((", startIdx);
  if (!isForall && !isExists) return null;
  const endIdx = findMatchingParenSmt(s, startIdx);
  if (endIdx < 0) return null;
  const varStart = startIdx + 10;
  const spIdx = s.indexOf(" ", varStart);
  if (spIdx < 0 || spIdx > endIdx) return null;
  const varName = s.slice(varStart, spIdx);
  const sortPart = " (_ BitVec 64))) ";
  if (!s.startsWith(sortPart, spIdx)) return null;
  const body = s.slice(spIdx + sortPart.length, endIdx);
  if (body.indexOf("(forall ") >= 0 || body.indexOf("(exists ") >= 0) return null;
  return { kind: isForall ? "forall" : "exists", varName, body, endIdx };
}

function collectSelectWitnessOffsets(exprs: readonly string[], ptrBases: readonly string[]): string[] {
  const addrs: string[] = [];
  const seenAddr = new Set<string>();
  for (let i = 0; i < exprs.length; i++) {
    const def = exprs[i] as string;
    if (def.indexOf("(forall ") >= 0 || def.indexOf("(exists ") >= 0) continue;
    let pos = 0;
    while (pos < def.length) {
      const idx = def.indexOf("(select ", pos);
      if (idx < 0) break;
      const end = findMatchingParenSmt(def, idx);
      if (end < 0) break;
      const sp1 = def.indexOf(" ", idx + 8);
      if (sp1 > 0 && sp1 < end) {
        const addr = def.slice(sp1 + 1, end).trim();
        if (addr.length > 0 && !seenAddr.has(addr)) {
          seenAddr.add(addr);
          addrs.push(addr);
        }
      }
      pos = idx + 8;
    }
  }
  const out: string[] = [];
  const seenOff = new Set<string>();
  for (let i = 0; i < addrs.length; i++) {
    const addr = addrs[i] as string;
    for (let j = 0; j < ptrBases.length; j++) {
      const base = ptrBases[j] as string;
      const off = "(bvsub " + addr + " " + base + ")";
      if (!seenOff.has(off)) {
        seenOff.add(off);
        out.push(off);
      }
    }
  }
  return out;
}

type BvorLeafPathInfo = {
  pathExpr: string;
  negated: boolean;
  testDefRaws: string[];
};

type BvorMaskTreeInfo = {
  orPathExpr: string;
  orNegated: boolean;
  leaves: string[];
  treeDefRaws: string[];
  leafPaths: Map<string, BvorLeafPathInfo>;
};

function analyzeBvorMaskTree(defs: readonly string[], path: readonly string[]): BvorMaskTreeInfo | null {
  const defBySym = new Map<string, { raw: string; rhs: string }>();
  for (let i = 0; i < defs.length; i++) {
    const d = defs[i] as string;
    if (d.startsWith("(= ") && d.endsWith(")")) {
      const sp = d.indexOf(" ", 3);
      if (sp > 3) {
        defBySym.set(d.slice(3, sp), { raw: d, rhs: d.slice(sp + 1, d.length - 1) });
      }
    }
  }
  let orPathExpr: string | null = null;
  let orNegated = false;
  const leaves: string[] = [];
  const treeDefRaws: string[] = [];
  const treeSeen = new Set<string>();
  for (let pi = 0; pi < path.length; pi++) {
    const p = path[pi] as string;
    const mDbl = p.match(/^\(not \(not (tb_\d+)\)\)$/);
    const mNeg = mDbl === null ? p.match(/^\(not (tb_\d+)\)$/) : null;
    const mPos = mDbl === null && mNeg === null ? p.match(/^(tb_\d+)$/) : null;
    const tbSym = mDbl !== null ? (mDbl[1] as string) : mNeg !== null ? (mNeg[1] as string) : mPos !== null ? (mPos[1] as string) : null;
    if (tbSym === null) continue;
    const tbEnt = defBySym.get(tbSym);
    if (tbEnt === undefined) continue;
    const mEq = tbEnt.rhs.match(/^\(= (t_\d+) #x0000000000000000\)$/);
    if (mEq === null) continue;
    const rootSym = mEq[1] as string;
    const rootEnt = defBySym.get(rootSym);
    if (rootEnt === undefined || !rootEnt.rhs.startsWith("(bvor ")) continue;
    const collectLeaves = (sym: string, depth: number): boolean => {
      if (depth > 8) return false;
      const ent = defBySym.get(sym);
      if (ent !== undefined) {
        const mOr = ent.rhs.match(/^\(bvor (t_\d+) (t_\d+)\)$/);
        if (mOr !== null) {
          if (!collectLeaves(mOr[1] as string, depth + 1)) return false;
          if (!collectLeaves(mOr[2] as string, depth + 1)) return false;
          if (!treeSeen.has(sym)) {
            treeSeen.add(sym);
            treeDefRaws.push(ent.raw);
          }
          return true;
        }
      }
      if (!leaves.includes(sym)) leaves.push(sym);
      return true;
    };
    if (collectLeaves(rootSym, 0) && leaves.length >= 2) {
      treeDefRaws.push(tbEnt.raw);
      orPathExpr = p;
      orNegated = mNeg !== null;
      break;
    }
    leaves.length = 0;
    treeDefRaws.length = 0;
    treeSeen.clear();
  }
  if (orPathExpr === null || leaves.length < 2) return null;

  const leafSet = new Set<string>(leaves);
  const leafPaths = new Map<string, BvorLeafPathInfo>();
  for (let pi = 0; pi < path.length; pi++) {
    const p = path[pi] as string;
    if (p === orPathExpr) continue;
    const mDbl = p.match(/^\(not \(not (tb_\d+)\)\)$/);
    const mNeg = mDbl === null ? p.match(/^\(not (tb_\d+)\)$/) : null;
    const mPos = mDbl === null && mNeg === null ? p.match(/^(tb_\d+)$/) : null;
    const tbSym = mDbl !== null ? (mDbl[1] as string) : mNeg !== null ? (mNeg[1] as string) : mPos !== null ? (mPos[1] as string) : null;
    if (tbSym === null) continue;
    const tbEnt = defBySym.get(tbSym);
    if (tbEnt === undefined) continue;
    const mEq = tbEnt.rhs.match(/^\(= (t_\d+) #x0000000000000000\)$/);
    if (mEq === null) continue;
    const tSym = mEq[1] as string;
    let leafSym: string | null = null;
    const testDefRaws: string[] = [];
    if (leafSet.has(tSym)) {
      leafSym = tSym;
      testDefRaws.push(tbEnt.raw);
    } else {
      const tEnt = defBySym.get(tSym);
      if (tEnt !== undefined) {
        const mAnd = tEnt.rhs.match(/^\(bvand (t_\d+) \1\)$/);
        if (mAnd !== null && leafSet.has(mAnd[1] as string)) {
          leafSym = mAnd[1] as string;
          testDefRaws.push(tEnt.raw, tbEnt.raw);
        }
      }
    }
    if (leafSym !== null && !leafPaths.has(leafSym)) {
      leafPaths.set(leafSym, { pathExpr: p, negated: mNeg !== null, testDefRaws });
    }
  }
  return { orPathExpr, orNegated, leaves, treeDefRaws, leafPaths };
}

function buildSingleScalarQuantQfParts(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  preInv: string | null,
  defs: readonly string[],
  path: readonly string[],
  goal: string,
  ptrBases: readonly string[],
  emittedLemmas?: Set<string>,
): string[][] | null {
  const hypForalls: { varName: string; body: string }[] = [];
  const preAssertsQf: string[] = [];
  for (let i = 0; i < preAsserts.length; i++) {
    const a = preAsserts[i] as string;
    if (a.indexOf("(exists ") >= 0) return null;
    if (a.indexOf("(forall ") < 0) {
      preAssertsQf.push(a);
      continue;
    }
    const aParts = splitTopAnds(a);
    for (let j = 0; j < aParts.length; j++) {
      const part = aParts[j] as string;
      if (part.indexOf("(exists ") >= 0) return null;
      if (part.indexOf("(forall ") < 0) {
        preAssertsQf.push(part);
        continue;
      }
      if (!part.startsWith("(forall ((")) return null;
      const parsed = parseQuantBv64At(part, 0);
      if (parsed === null || parsed.kind !== "forall" || parsed.endIdx !== part.length - 1) return null;
      hypForalls.push({ varName: parsed.varName, body: parsed.body });
    }
  }
  let preInvQf: string | null = null;
  if (preInv !== null) {
    const preParts = splitTopAnds(preInv);
    const kept: string[] = [];
    for (let i = 0; i < preParts.length; i++) {
      const part = preParts[i] as string;
      if (part.indexOf("(exists ") >= 0) return null;
      if (part.indexOf("(forall ") < 0) {
        kept.push(part);
        continue;
      }
      if (!part.startsWith("(forall ((")) return null;
      const parsed = parseQuantBv64At(part, 0);
      if (parsed === null || parsed.kind !== "forall" || parsed.endIdx !== part.length - 1) return null;
      hypForalls.push({ varName: parsed.varName, body: parsed.body });
    }
    preInvQf = kept.length === 0 ? "true" : kept.length === 1 ? (kept[0] as string) : "(and " + kept.join(" ") + ")";
  }
  const pathQf: string[] = [];
  const pathNegExForalls: Array<{ raw: string; varName: string; body: string }> = [];
  for (let i = 0; i < path.length; i++) {
    const p = path[i] as string;
    if (p.indexOf("(exists ") >= 0) return null;
    if (p.indexOf("(forall ") < 0) {
      pathQf.push(p);
      continue;
    }
    if (!p.startsWith("(forall ((")) return null;
    const parsed = parseQuantBv64At(p, 0);
    if (parsed === null || parsed.kind !== "forall" || parsed.endIdx !== p.length - 1) return null;
    if (parsed.body.startsWith("(not ")) {
      pathNegExForalls.push({ raw: p, varName: parsed.varName, body: parsed.body });
    } else {
      hypForalls.push({ varName: parsed.varName, body: parsed.body });
    }
  }
  for (let i = 0; i < defs.length; i++) {
    const d = defs[i] as string;
    if (d.indexOf("(forall ") >= 0 || d.indexOf("(exists ") >= 0) return null;
  }

  const sk = "sk_0";
  const witnesses = collectSelectWitnessOffsets([...defs, ...pathQf], ptrBases);
  const gIdx = goal.indexOf("(forall ((") >= 0 ? goal.indexOf("(forall ((") : goal.indexOf("(exists ((");
  const subGoals: string[] = [];
  const hasGoalForall = goal.indexOf("(forall ((") >= 0;
  const hasGoalExists = goal.indexOf("(exists ((") >= 0;

  if (gIdx < 0) {
    subGoals.push(goal);
  } else {
    const gQuant = parseQuantBv64At(goal, gIdx);
    if (gQuant === null) return null;
    if (goal.indexOf("(forall ((", gQuant.endIdx + 1) >= 0 || goal.indexOf("(exists ((", gQuant.endIdx + 1) >= 0) return null;
    const gSkBody = substSmtSymbol(gQuant.body, gQuant.varName, sk);
    const eqPrefixEnd = gIdx - 1;
    if (eqPrefixEnd >= 3 && goal.charCodeAt(eqPrefixEnd) === 0x20) {
      let eqStart = -1;
      let depth = 0;
      for (let i = eqPrefixEnd - 1; i >= 0; i--) {
        const c = goal.charCodeAt(i);
        if (c === 0x29) depth += 1;
        else if (c === 0x28) {
          if (depth === 0) {
            if (goal.startsWith("(= ", i)) eqStart = i;
            break;
          }
          depth -= 1;
        }
      }
      if (eqStart === 0 && gQuant.endIdx + 1 === goal.length - 1 && goal.charCodeAt(goal.length - 1) === 0x29) {
        const flagTerm = goal.slice(3, eqPrefixEnd).trim();
        if (gQuant.kind === "forall") {
          const insts: string[] = [];
          for (let i = 0; i < witnesses.length && i < 256; i++) {
            insts.push(substSmtSymbol(gQuant.body, gQuant.varName, witnesses[i] as string));
          }
          subGoals.push("(=> " + flagTerm + " " + gSkBody + ")");
          const negRhs = insts.length === 1 ? "(not " + (insts[0] as string) + ")" : "(not (and " + insts.join(" ") + "))";
          subGoals.push(insts.length === 0 ? flagTerm : "(=> (not " + flagTerm + ") " + negRhs + ")");
        } else {
          // Detect 64-bit SIMD mask symbol in `defs` (`(= M (concat (ite ...) ...))` with 64 `ite` lanes)
          // for `(g3)` bit-mask splitting when `flagTerm` proves a wide `exists` (>= 16 witnesses).
          let wideMaskSym: string | null = null;
          if (witnesses.length >= 16 && ptrBases.length === 1) {
            for (let d = 0; d < defs.length; d++) {
              const df = defs[d] as string;
              if (df.startsWith("(= ") && df.indexOf("(concat ") >= 0 && df.indexOf("#b1 #b0") >= 0) {
                const sp = df.indexOf(" ", 3);
                if (sp > 3) {
                  const sym = df.slice(3, sp);
                  let bCount = 0;
                  let p = 0;
                  while ((p = df.indexOf("#b1 #b0", p)) >= 0) { bCount += 1; p += 7; }
                  if (bCount === 64) { wideMaskSym = sym; break; }
                }
              }
            }
          }
          if (wideMaskSym !== null && witnesses.length >= 16) {
            const byLane: string[][] = [];
            for (let k = 0; k < 64; k++) byLane.push([]);
            for (let i = 0; i < witnesses.length && i < 256; i++) {
              const w = witnesses[i] as string;
              const mOff = w.match(/#x([0-9a-f]{16})\)/);
              const off = mOff !== null ? parseInt((mOff[1] as string).slice(-4), 16) : 0;
              (byLane[off & 63] as string[]).push(w);
            }
            const zeroBody = substSmtSymbol(gQuant.body, gQuant.varName, witnesses[0] as string);
            subGoals.push("(=> (= " + wideMaskSym + " #x0000000000000000) (=> " + flagTerm + " " + zeroBody + "))");
            for (let k = 0; k < 64; k++) {
              const lw = byLane[k] as string[];
              const laneBodies: string[] = [];
              for (let j = 0; j < lw.length; j++) {
                laneBodies.push(substSmtSymbol(gQuant.body, gQuant.varName, lw[j] as string));
              }
              const laneRhs =
                laneBodies.length === 0
                  ? "false"
                  : laneBodies.length === 1
                    ? (laneBodies[0] as string)
                    : "(or " + laneBodies.join(" ") + ")";
              subGoals.push(
                "(=> (= ((_ extract " + String(k) + " " + String(k) + ") " + wideMaskSym + ") #b1) (=> " + flagTerm + " " + laneRhs + "))",
              );
            }
          } else {
            const bodies: string[] = [];
            for (let i = 0; i < witnesses.length && i < 256; i++) {
              bodies.push(substSmtSymbol(gQuant.body, gQuant.varName, witnesses[i] as string));
            }
            const posRhs =
              bodies.length === 0
                ? "false"
                : bodies.length === 1
                  ? (bodies[0] as string)
                  : "(not (and " + bodies.map((b) => "(not " + b + ")").join(" ") + "))";
            subGoals.push(bodies.length === 0 ? "(not " + flagTerm + ")" : "(=> " + flagTerm + " " + posRhs + ")");
          }
          subGoals.push("(=> (not " + flagTerm + ") (not " + gSkBody + "))");
        }
      }
    }
    if (subGoals.length === 0) {
      if (gQuant.kind === "exists") {
        const openOps: Array<{ op: string; start: number }> = [];
        for (let i = 0; i < gIdx; i++) {
          const c = goal.charCodeAt(i);
          if (c === 0x28) {
            const sp = goal.indexOf(" ", i + 1);
            openOps.push({ op: sp > i && sp <= gIdx ? goal.slice(i + 1, sp) : "", start: i });
          } else if (c === 0x29) {
            openOps.pop();
          }
        }
        for (let i = 0; i < openOps.length; i++) {
          const frame = openOps[i] as { op: string; start: number };
          if (frame.op === "and" || frame.op === "or") continue;
          if (frame.op === "ite") {
            const condStart = frame.start + 5;
            const condEnd = goal.charCodeAt(condStart) === 0x28
              ? findMatchingParenSmt(goal, condStart)
              : goal.indexOf(" ", condStart) - 1;
            if (condEnd > 0 && gIdx > condEnd) continue;
          }
          return null;
        }
        const mMaskIte = goal.match(/^\(ite \(not \(= ([A-Za-z_][A-Za-z0-9_]*) #x0000000000000000\)\) /);
        const isFixed64Range =
          gQuant.body.startsWith("(and (and (bvule #x0000000000000000 " + gQuant.varName + ") (bvult " + gQuant.varName + " #x0000000000000040)) ");
        let pathNonZeroMask: string | null = null;
        if (isFixed64Range) {
          for (let pi = pathQf.length - 1; pi >= 0; pi--) {
            const mp = (pathQf[pi] as string).match(/^\(not (tb_\d+)\)$/);
            if (mp === null) continue;
            const tbSym = mp[1] as string;
            const tbDef = defs.find((d) => d.startsWith("(= " + tbSym + " "));
            if (tbDef === undefined) continue;
            const mt = tbDef.match(/^\(= tb_\d+ \(= (t_\d+) #x0000000000000000\)\)$/);
            if (mt === null) continue;
            const tSym = mt[1] as string;
            const tDef = defs.find((d) => d.startsWith("(= " + tSym + " "));
            const mAnd = tDef !== undefined ? tDef.match(/^\(= t_\d+ \(bvand (t_\d+) \1\)\)$/) : null;
            pathNonZeroMask = mAnd !== null ? (mAnd[1] as string) : tSym;
            break;
          }
        }
        if (isFixed64Range && pathNonZeroMask !== null) {
          const zeroRepl = substSmtSymbol(gQuant.body, gQuant.varName, bv64Int(0));
          subGoals.push(
            "(=> (= " + pathNonZeroMask + " #x0000000000000000) " + goal.slice(0, gIdx) + zeroRepl + goal.slice(gQuant.endIdx + 1) + ")",
          );
          for (let k = 0; k < 64; k++) {
            const kRepl = substSmtSymbol(gQuant.body, gQuant.varName, bv64Int(k));
            subGoals.push(
              "(=> (= ((_ extract " + String(k) + " " + String(k) + ") " + pathNonZeroMask + ") #b1) " +
              goal.slice(0, gIdx) + kRepl + goal.slice(gQuant.endIdx + 1) + ")",
            );
          }
        } else if (mMaskIte !== null && witnesses.length > 64 && ptrBases.length === 1) {
          const maskSym = mMaskIte[1] as string;
          const byLane: string[][] = [];
          for (let k = 0; k < 64; k++) byLane.push([]);
          for (let i = 0; i < witnesses.length && i < 256; i++) {
            const w = witnesses[i] as string;
            const mOff = w.match(/#x([0-9a-f]{16})\)/);
            const off = mOff !== null ? parseInt((mOff[1] as string).slice(-4), 16) : 0;
            (byLane[off & 63] as string[]).push(w);
          }
          const zeroRepl = substSmtSymbol(gQuant.body, gQuant.varName, witnesses[0] as string);
          subGoals.push("(=> (= " + maskSym + " #x0000000000000000) " + goal.slice(0, gIdx) + zeroRepl + goal.slice(gQuant.endIdx + 1) + ")");
          for (let k = 0; k < 64; k++) {
            const lw = byLane[k] as string[];
            const insts: string[] = [];
            for (let j = 0; j < lw.length; j++) {
              insts.push(substSmtSymbol(gQuant.body, gQuant.varName, lw[j] as string));
            }
            const repl = insts.length === 0 ? "false" : insts.length === 1 ? (insts[0] as string) : "(or " + insts.join(" ") + ")";
            subGoals.push(
              "(=> (= ((_ extract " + String(k) + " " + String(k) + ") " + maskSym + ") #b1) " +
              goal.slice(0, gIdx) + repl + goal.slice(gQuant.endIdx + 1) + ")",
            );
          }
        } else {
          let repl = "false";
          if (witnesses.length === 1) {
            repl = substSmtSymbol(gQuant.body, gQuant.varName, witnesses[0] as string);
          } else if (witnesses.length > 1) {
            const insts: string[] = [];
            for (let i = 0; i < witnesses.length && i < 256; i++) {
              insts.push(substSmtSymbol(gQuant.body, gQuant.varName, witnesses[i] as string));
            }
            repl = "(or " + insts.join(" ") + ")";
          }
          subGoals.push(goal.slice(0, gIdx) + repl + goal.slice(gQuant.endIdx + 1));
        }
      } else {
        const openOps: string[] = [];
        for (let i = 0; i < gIdx; i++) {
          const c = goal.charCodeAt(i);
          if (c === 0x28) {
            const sp = goal.indexOf(" ", i + 1);
            openOps.push(sp > i && sp <= gIdx ? goal.slice(i + 1, sp) : "");
          } else if (c === 0x29) {
            openOps.pop();
          }
        }
        for (let i = 0; i < openOps.length; i++) {
          if (openOps[i] !== "and") return null;
        }
        subGoals.push(goal.slice(0, gIdx) + gSkBody + goal.slice(gQuant.endIdx + 1));
      }
    }
  }

  // Collect ground `(select <mem> <addr>)` addresses from `exprs` so `fa_*` stack-private
  // memory-frame hypotheses can be instantiated directly at every accessed address.
  const collectSelectAddrs = (exprs: readonly string[], out: string[], seen: Set<string>, limit: number): void => {
    for (let e = 0; e < exprs.length && out.length < limit; e++) {
      const s = exprs[e] as string;
      let pos = 0;
      while (pos < s.length && out.length < limit) {
        const idx = s.indexOf("(select ", pos);
        if (idx < 0) break;
        const end = findMatchingParenSmt(s, idx);
        if (end < 0) break;
        let p = idx + 8;
        while (p < end && s.charCodeAt(p) === 0x20) p += 1;
        if (p < end && s.charCodeAt(p) === 0x28) {
          const mEnd = findMatchingParenSmt(s, p);
          if (mEnd < 0) { pos = idx + 8; continue; }
          p = mEnd + 1;
        } else {
          while (p < end && s.charCodeAt(p) !== 0x20 && s.charCodeAt(p) !== 0x29) p += 1;
        }
        while (p < end && s.charCodeAt(p) === 0x20) p += 1;
        const addr = s.slice(p, end).trim();
        if (
          addr.length > 0 &&
          addr.indexOf("(forall ") < 0 &&
          addr.indexOf("(exists ") < 0 &&
          addr.indexOf("(let ") < 0 &&
          !seen.has(addr)
        ) {
          seen.add(addr);
          out.push(addr);
        }
        pos = idx + 8;
      }
    }
  };

  // Index `defs` by LHS symbol for backward dependency slicing and detect any `bsf`/`tzcnt`
  // index symbol + wide SIMD memory-load base/stride for exhaustive BV/interval partitioning.
  const defEntries: { sym: string; raw: string; rhs: string }[] = [];
  const defByName = new Map<string, { sym: string; raw: string; rhs: string }>();
  let bsfSym: string | null = null;
  let bsfBits = 32;
  let simdLoadBase: string | null = null;
  let simdLoadSym: string | null = null;
  const simdLoadConsumers = new Set<string>();
  let simdStride = 0;
  let storeMemSym: string | null = null;
  let storeBase: string | null = null;
  let storeWidth = 0;
  for (let i = 0; i < defs.length; i++) {
    const d = defs[i] as string;
    if (d.startsWith("(= ") && d.endsWith(")")) {
      const sp = d.indexOf(" ", 3);
      if (sp > 3) {
        const sym = d.slice(3, sp);
        const rhs = d.slice(sp + 1, d.length - 1);
        const entry = { sym, raw: d, rhs };
        defEntries.push(entry);
        defByName.set(sym, entry);
        if (storeMemSym === null && sym.startsWith("tm_") && rhs.startsWith("(store ")) {
          let cnt = 0;
          let p = 0;
          while (rhs.startsWith("(store ", p)) { cnt += 1; p += 7; }
          const mInner = rhs.slice(p).match(/^([A-Za-z_][A-Za-z0-9_]*) ([A-Za-z_][A-Za-z0-9_]*) /);
          if (mInner !== null && (cnt === 1 || cnt === 8 || cnt === 16)) {
            storeMemSym = sym;
            storeBase = mInner[2] as string;
            storeWidth = cnt;
          }
        }
        if (bsfSym === null) {
          if (
            rhs.startsWith("(ite (= ((_ extract 0 0) ") &&
            (rhs.indexOf("#x00000000 (ite (= ((_ extract 1 1) ") >= 0 ||
              rhs.indexOf("#x0000000000000000 (ite (= ((_ extract 1 1) ") >= 0)
          ) {
            bsfSym = sym;
            bsfBits = rhs.indexOf("#x0000000000000000 ") >= 0 ? 64 : 32;
          }
        }
        if (simdLoadBase === null && rhs.startsWith("(concat ")) {
          const loadAddrs: string[] = [];
          collectSelectAddrs([rhs], loadAddrs, new Set<string>(), 80);
          if (loadAddrs.length === 16 || loadAddrs.length === 32 || loadAddrs.length === 64) {
            const lastAddr = loadAddrs[loadAddrs.length - 1] as string;
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(lastAddr)) {
              simdLoadBase = lastAddr;
              simdLoadSym = sym;
              simdStride = loadAddrs.length;
            }
          }
        } else if (simdLoadSym !== null && rhs.startsWith("(concat ") && rhs.indexOf(simdLoadSym) >= 0) {
          simdLoadConsumers.add(sym);
        }
      }
    }
  }
  const sliceDefsFor = (roots: readonly string[]): { sliced: string[]; usedSyms: Set<string> } => {
    const used = new Set<string>();
    const queue: string[] = [];
    const scanTokens = (s: string): void => {
      let i = 0;
      while (i < s.length) {
        const ch = s.charCodeAt(i);
        if ((ch >= 97 && ch <= 122) || (ch >= 65 && ch <= 90) || ch === 95) {
          let j = i + 1;
          while (j < s.length) {
            const c2 = s.charCodeAt(j);
            if ((c2 >= 97 && c2 <= 122) || (c2 >= 65 && c2 <= 90) || (c2 >= 48 && c2 <= 57) || c2 === 95) j += 1;
            else break;
          }
          const tok = s.slice(i, j);
          if (!used.has(tok) && defByName.has(tok)) {
            used.add(tok);
            queue.push(tok);
          }
          i = j;
        } else {
          i += 1;
        }
      }
    };
    for (let i = 0; i < roots.length; i++) scanTokens(roots[i] as string);
    while (queue.length > 0) {
      const sym = queue.pop() as string;
      const ent = defByName.get(sym);
      if (ent !== undefined) scanTokens(ent.rhs);
    }
    const sliced: string[] = [];
    for (let i = 0; i < defs.length; i++) {
      const d = defs[i] as string;
      if (d.startsWith("(= ")) {
        const sp = d.indexOf(" ", 3);
        if (sp > 3) {
          const sym = d.slice(3, sp);
          if (!used.has(sym)) continue;
        }
      }
      sliced.push(d);
    }
    return { sliced, usedSyms: used };
  };
  const bvHexLit = (val: number, bits: number): string => {
    const nibbles = bits / 4;
    let h = val.toString(16);
    while (h.length < nibbles) h = "0" + h;
    return "#x" + h;
  };

  const primaryPtr = ptrBases.length > 0 ? (ptrBases[0] as string) : null;
  const outParts: string[][] = [];

  // Pre-prove pure scalar `(ite (bvult (bvsub R X) #xK) ...)` exit-branch conditions once in a tiny
  // vector-free `QF_BV` part and chain the proved fact into all downstream parts via `reduction-check.ts`.
  const chainedConds: string[] = [];
  let provedIteBranch: "then" | "else" | null = null;
  let provedIteCond: string | null = null;
  {
    const allSubText = subGoals.join(" ");
    const mIteCond = allSubText.match(/\(ite (\(bvult \(bvsub ([A-Za-z_][A-Za-z0-9_]*) ([A-Za-z_][A-Za-z0-9_]*)\) (#x[0-9a-f]{16})\)) /);
    if (mIteCond !== null && preInvQf !== null) {
      const condExpr = mIteCond[1] as string;
      const xSym = mIteCond[3] as string;
      const kHex = mIteCond[4] as string;
      let candidateFact: string | null = null;
      if (xSym.startsWith("t_") && pathQf.some((p) => p.startsWith("(not (or tb_"))) {
        candidateFact = condExpr;
        provedIteBranch = "then";
        provedIteCond = condExpr;
      } else if (xSym.startsWith("sl_") && preInvQf.indexOf("(bvule " + xSym + " (bvsub ") >= 0 && preInvQf.indexOf(kHex) >= 0) {
        candidateFact = "(not " + condExpr + ")";
        provedIteBranch = "else";
        provedIteCond = condExpr;
      }
      if (candidateFact !== null) {
        if (emittedLemmas === undefined || !emittedLemmas.has(candidateFact)) {
          if (emittedLemmas !== undefined) emittedLemmas.add(candidateFact);
          const bvDecls = headerDecls.filter((d) => d.indexOf("zmm") < 0 && d.indexOf("ymm") < 0 && d.indexOf("xmm") < 0 && d.indexOf("_k") < 0 && d.indexOf("(Array ") < 0);
          const bvPre = preAssertsQf.filter((a) => a.indexOf("zmm") < 0 && a.indexOf("ymm") < 0 && a.indexOf("xmm") < 0 && a.indexOf("(select ") < 0 && a.indexOf("s0_rsp") < 0);
          const bvInv = splitTopAnds(preInvQf).filter((c) => c.indexOf("zmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("xmm") < 0 && c.indexOf("_k") < 0 && c.indexOf("(select ") < 0 && c.indexOf("_mem") < 0);
          const bvPath: string[] = [];
          for (let pi = 0; pi < pathQf.length; pi++) {
            const pq = pathQf[pi] as string;
            const { sliced: pDefs } = sliceDefsFor([pq]);
            let hasMem = pq.indexOf("(select ") >= 0;
            for (let di = 0; !hasMem && di < pDefs.length; di++) {
              if ((pDefs[di] as string).indexOf("(select ") >= 0) hasMem = true;
            }
            if (!hasMem) bvPath.push(pq);
          }
          const { sliced: bvDefs } = sliceDefsFor([candidateFact, ...bvPath]);
          const bvDefsClean = bvDefs.filter((d) => d.indexOf("(select ") < 0 && d.indexOf("zmm") < 0 && d.indexOf("ymm") < 0 && d.indexOf("xmm") < 0);
          outParts.push([
            "(set-logic QF_BV)",
            ...bvDecls,
            ...bvPre.map((a) => "(assert " + a + ")"),
            ...bvInv.map((c) => "(assert " + c + ")"),
            ...bvDefsClean.map((d) => "(assert " + d + ")"),
            ...bvPath.map((p) => "(assert " + p + ")"),
            "(assert (not " + candidateFact + "))",
            "(check-sat)",
          ]);
        }
        chainedConds.push(candidateFact);
      }
    }
    // Pre-prove scalar `(ite (bvult (bvsub R ptr) len) ...)` exit-branch bound when `R = base + bsfOut`
    // and `bsf` input is proved non-zero by the path guard (eliminates redundant 64-bit `bvult` bit-blasting
    // across every per-lane `bsf` split part).
    if (bsfSym !== null && bsfBits === 64 && preInvQf !== null) {
      const mBsfIte = allSubText.match(
        /\(ite (\(bvult \(bvsub (t_\d+) ([A-Za-z_][A-Za-z0-9_]*)\) (\((?:bvsub [A-Za-z_][A-Za-z0-9_]* [A-Za-z_][A-Za-z0-9_]*)\)|[A-Za-z_][A-Za-z0-9_]*)\)) /,
      );
      if (mBsfIte !== null) {
        const boundCond = mBsfIte[1] as string;
        const rSym = mBsfIte[2] as string;
        const rEnt = defByName.get(rSym);
        const bsfEnt = defByName.get(bsfSym);
        let bsfOutSym: string | null = null;
        let bsfZeroFlag: string | null = null;
        for (let di = 0; di < defEntries.length; di++) {
          const de = defEntries[di] as { sym: string; raw: string; rhs: string };
          const mW = de.rhs.match(new RegExp("^\\(ite (tb_\\d+) ubv_\\d+ " + bsfSym + "\\)$"));
          if (mW !== null) {
            bsfOutSym = de.sym;
            bsfZeroFlag = mW[1] as string;
            break;
          }
        }
        const mIn = bsfEnt !== undefined ? bsfEnt.rhs.match(/\(\(_ extract 0 0\) (t_\d+)\)/) : null;
        const maskSym = mIn !== null ? (mIn[1] as string) : null;
        if (
          rEnt !== undefined &&
          bsfEnt !== undefined &&
          bsfOutSym !== null &&
          bsfZeroFlag !== null &&
          maskSym !== null &&
          rEnt.rhs.indexOf(bsfOutSym) >= 0 &&
          preInvQf.indexOf("#x0000000000000040") >= 0
        ) {
          // Find scalar non-zero test path condition on `maskSym` (e.g. `(not tb_9)` where `tb_9 = (= t_8 0)` and `t_8 = (bvand mask mask)`).
          let nzPathExpr: string | null = null;
          const nzDefRaws: string[] = [];
          for (let pi = 0; pi < pathQf.length; pi++) {
            const pq = pathQf[pi] as string;
            const mNot = pq.match(/^\(not (tb_\d+)\)$/);
            if (mNot === null) continue;
            const tbEnt = defByName.get(mNot[1] as string);
            if (tbEnt === undefined) continue;
            const mEq = tbEnt.rhs.match(/^\(= (t_\d+) #x0000000000000000\)$/);
            if (mEq === null) continue;
            const tTest = mEq[1] as string;
            if (tTest === maskSym) {
              nzPathExpr = pq;
              nzDefRaws.push(tbEnt.raw);
              break;
            }
            const tTestEnt = defByName.get(tTest);
            if (tTestEnt !== undefined && tTestEnt.rhs === "(bvand " + maskSym + " " + maskSym + ")") {
              nzPathExpr = pq;
              nzDefRaws.push(tTestEnt.raw, tbEnt.raw);
              break;
            }
          }
          const zeroFlagEnt = defByName.get(bsfZeroFlag);
          const outEnt = defByName.get(bsfOutSym);
          if (nzPathExpr !== null && zeroFlagEnt !== undefined && outEnt !== undefined) {
            const bsfBoundFact = "(bvult " + bsfOutSym + " #x0000000000000040)";
            const bvDecls = headerDecls.filter((d) => d.indexOf("zmm") < 0 && d.indexOf("ymm") < 0 && d.indexOf("xmm") < 0 && d.indexOf("_k") < 0 && d.indexOf("(Array ") < 0 && d.indexOf("BitVec 512") < 0 && d.indexOf("BitVec 256") < 0 && d.indexOf("BitVec 128") < 0);
            if (emittedLemmas === undefined || !emittedLemmas.has(bsfBoundFact)) {
              if (emittedLemmas !== undefined) emittedLemmas.add(bsfBoundFact);
              outParts.push([
                "(set-logic QF_BV)",
                ...bvDecls,
                ...nzDefRaws.map((d) => "(assert " + d + ")"),
                "(assert " + bsfEnt.raw + ")",
                "(assert " + zeroFlagEnt.raw + ")",
                "(assert " + outEnt.raw + ")",
                "(assert " + nzPathExpr + ")",
                "(assert (not " + bsfBoundFact + "))",
                "(check-sat)",
              ]);
            }
            chainedConds.push(bsfBoundFact);
            if (emittedLemmas === undefined || !emittedLemmas.has(boundCond)) {
              if (emittedLemmas !== undefined) emittedLemmas.add(boundCond);
              const bvPre = preAssertsQf.filter((a) => a.indexOf("zmm") < 0 && a.indexOf("ymm") < 0 && a.indexOf("xmm") < 0 && a.indexOf("(select ") < 0 && a.indexOf("s0_rsp") < 0);
              const bvInv = splitTopAnds(preInvQf).filter((c) => c.indexOf("zmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("xmm") < 0 && c.indexOf("_k") < 0 && c.indexOf("(select ") < 0 && c.indexOf("_mem") < 0);
              const bvPath: string[] = [];
              for (let pi = 0; pi < pathQf.length; pi++) {
                const pq = pathQf[pi] as string;
                if (pq === nzPathExpr) continue;
                const { sliced: pDefs } = sliceDefsFor([pq]);
                if (pq.indexOf("(select ") < 0 && pDefs.every((d) => d.indexOf("(select ") < 0)) bvPath.push(pq);
              }
              const { sliced: pDefs } = sliceDefsFor(bvPath);
              outParts.push([
                "(set-logic QF_BV)",
                ...bvDecls,
                ...bvPre.map((a) => "(assert " + a + ")"),
                ...bvInv.map((c) => "(assert " + c + ")"),
                ...pDefs.filter((d) => d.indexOf("(select ") < 0).map((d) => "(assert " + d + ")"),
                "(assert " + rEnt.raw + ")",
                ...bvPath.map((p) => "(assert " + p + ")"),
                "(assert " + bsfBoundFact + ")",
                "(assert (not " + boundCond + "))",
                "(check-sat)",
              ]);
            }
            chainedConds.push(boundCond);
          }
        }
      }
    }
  }

  // Decompose multi-chunk `bvor` 64-bit mask path conditions (`tb_or = (= (bvor m0 (bvor m1 ...)) 0)`)
  // so each per-lane / unrolled sub-goal pulls in ONLY its own 64-byte chunk instead of all chunks.
  const bvorInfo = analyzeBvorMaskTree(defs, pathQf);
  const bvorLeafChainedEq = new Map<string, string>();
  let bvorMode: "none" | "all_zero" | "some_hit" = "none";
  if (bvorInfo !== null) {
    if (!bvorInfo.orNegated) {
      bvorMode = "all_zero";
      const scalarDecls = headerDecls.filter((d) => d.indexOf("(Array ") < 0 && d.indexOf("BitVec 512") < 0 && d.indexOf("BitVec 256") < 0 && d.indexOf("BitVec 128") < 0 && d.indexOf("zmm") < 0 && d.indexOf("ymm") < 0 && d.indexOf("xmm") < 0);
      for (let li = 0; li < bvorInfo.leaves.length; li++) {
        const leaf = bvorInfo.leaves[li] as string;
        const eqFact = "(bvule " + leaf + " #x0000000000000000)";
        bvorLeafChainedEq.set(leaf, eqFact);
        if (emittedLemmas === undefined || !emittedLemmas.has(eqFact)) {
          if (emittedLemmas !== undefined) emittedLemmas.add(eqFact);
          outParts.push([
            "(set-logic QF_BV)",
            ...scalarDecls,
            ...bvorInfo.treeDefRaws.map((d) => "(assert " + d + ")"),
            "(assert " + bvorInfo.orPathExpr + ")",
            "(assert (not " + eqFact + "))",
            "(check-sat)",
          ]);
        }
      }
    } else {
      let hasHit = false;
      for (const lp of bvorInfo.leafPaths.values()) {
        if (lp.negated) { hasHit = true; break; }
      }
      if (hasHit) bvorMode = "some_hit";
    }
  }
  const bvorLeafPathExprSet = new Set<string>();
  if (bvorInfo !== null) {
    for (const lp of bvorInfo.leafPaths.values()) bvorLeafPathExprSet.add(lp.pathExpr);
  }
  const resolvePtrDelta = (ptrSym: string): number | null => {
    if (ptrSym.startsWith("sl_")) return 0;
    const ent = defByName.get(ptrSym);
    if (ent === undefined) return null;
    const mAdd = ent.rhs.match(/^\(bvadd sl_[0-9a-f]+_[a-z0-9]+ #x([0-9a-f]{16})\)$/);
    if (mAdd === null) return null;
    return parseInt((mAdd[1] as string).slice(-4), 16);
  };
  const extractUnrollChunkInfo = (
    sgText: string,
  ): { chunkIdx: number; beforeLoopPtr: boolean; ptrDelta: number; jTerm: string; posExpr: string } | null => {
    // Match unrolled index `(bvsub (bvadd <posExpr> #xK) #xS)` inside `(and (bvule #x0 <J>) (bvult <J> <posExpr>))`
    const unrollPfx = "(and (bvule #x0000000000000000 ";
    const uIdx = sgText.indexOf(unrollPfx);
    if (uIdx < 0) return null;
    const jStart = uIdx + unrollPfx.length;
    if (sgText.charCodeAt(jStart) !== 0x28) return null;
    const jEnd = findMatchingParenSmt(sgText, jStart);
    if (jEnd <= jStart) return null;
    const jTerm = sgText.slice(jStart, jEnd + 1);
    const mSub = jTerm.match(/^\(bvsub \(bvadd (.+) #x([0-9a-f]{16})\) #x([0-9a-f]{16})\)$/);
    if (mSub === null) return null;
    const posExpr = mSub[1] as string;
    const kVal = parseInt((mSub[2] as string).slice(-4), 16);
    const strideVal = parseInt((mSub[3] as string).slice(-4), 16);
    if (strideVal !== 256) return null;
    let hiPtr: string | null = null;
    if (posExpr.startsWith("(bvsub ")) {
      const mDirect = posExpr.match(/^\(bvsub ([A-Za-z_][A-Za-z0-9_]*) [A-Za-z_][A-Za-z0-9_]*\)$/);
      if (mDirect !== null) hiPtr = mDirect[1] as string;
    } else if (posExpr.startsWith("(ite ") && provedIteBranch !== null && provedIteCond !== null && posExpr.startsWith("(ite " + provedIteCond + " ")) {
      const rest = posExpr.slice(6 + provedIteCond.length, posExpr.length - 1).trim();
      const tEnd = rest.startsWith("(") ? findMatchingParenSmt(rest, 0) : rest.indexOf(" ") - 1;
      if (tEnd > 0) {
        const branchExpr = provedIteBranch === "then" ? rest.slice(0, tEnd + 1).trim() : rest.slice(tEnd + 1).trim();
        const mBr = branchExpr.match(/^\(bvsub ([A-Za-z_][A-Za-z0-9_]*) [A-Za-z_][A-Za-z0-9_]*\)$/);
        if (mBr !== null) hiPtr = mBr[1] as string;
      }
    }
    if (hiPtr === null) return null;
    const ptrDelta = resolvePtrDelta(hiPtr);
    if (ptrDelta === null) return null;
    const relOff = ptrDelta + kVal - strideVal;
    if (relOff < 0) return { chunkIdx: -1, beforeLoopPtr: true, ptrDelta, jTerm, posExpr };
    return { chunkIdx: Math.floor(relOff / 64), beforeLoopPtr: false, ptrDelta, jTerm, posExpr };
  };
  // Extract loop-invariant upper bound expression `<invHi>` from `(bvult <varName> <invHi>)` in `hypForalls`.
  let invRangeHi: string | null = null;
  for (let hi = 0; hi < hypForalls.length; hi++) {
    const hf = hypForalls[hi] as { varName: string; body: string };
    if (hf.varName.startsWith("fa_")) continue;
    const pfx = "(bvult " + hf.varName + " ";
    const idx = hf.body.indexOf(pfx);
    if (idx < 0) continue;
    const s = idx + pfx.length;
    const e = hf.body.charCodeAt(s) === 0x28 ? findMatchingParenSmt(hf.body, s) + 1 : hf.body.indexOf(")", s);
    if (e > s) {
      const cand = hf.body.slice(s, e).trim();
      if (cand.length > 0 && cand.indexOf("zmm") < 0 && cand.indexOf("(select ") < 0) {
        invRangeHi = cand;
        break;
      }
    }
  }
  const pruneUnusedDecls = (partLines: readonly string[]): string[] => {
    const usedBodySyms = new Set<string>();
    for (let i = 0; i < partLines.length; i++) {
      const ln = partLines[i] as string;
      if (ln.startsWith("(declare-const ")) continue;
      let p = 0;
      while (p < ln.length) {
        const ch = ln.charCodeAt(p);
        if ((ch >= 97 && ch <= 122) || (ch >= 65 && ch <= 90) || ch === 95) {
          let q = p + 1;
          while (q < ln.length) {
            const c2 = ln.charCodeAt(q);
            if ((c2 >= 97 && c2 <= 122) || (c2 >= 65 && c2 <= 90) || (c2 >= 48 && c2 <= 57) || c2 === 95) q += 1;
            else break;
          }
          usedBodySyms.add(ln.slice(p, q));
          p = q;
        } else {
          p += 1;
        }
      }
    }
    const out: string[] = [];
    for (let i = 0; i < partLines.length; i++) {
      const ln = partLines[i] as string;
      if (ln.startsWith("(declare-const ")) {
        const sp = ln.indexOf(" ", 15);
        if (sp > 15 && !usedBodySyms.has(ln.slice(15, sp))) continue;
      }
      out.push(ln);
    }
    return out;
  };
  const emitPureScalarLemma = (lemmaFact: string): void => {
    if (emittedLemmas !== undefined && emittedLemmas.has(lemmaFact)) return;
    if (emittedLemmas !== undefined) emittedLemmas.add(lemmaFact);
    const bvPre = preAssertsQf.filter((a) => a.indexOf("zmm") < 0 && a.indexOf("ymm") < 0 && a.indexOf("xmm") < 0 && a.indexOf("(select ") < 0);
    const bvInv = preInvQf !== null
      ? splitTopAnds(preInvQf).filter((c) => c.indexOf("zmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("xmm") < 0 && c.indexOf("_k") < 0 && c.indexOf("(select ") < 0 && c.indexOf("_mem") < 0)
      : [];
    const bvPath: string[] = [];
    for (let pi = 0; pi < pathQf.length; pi++) {
      const pq = pathQf[pi] as string;
      const { sliced: pDefs } = sliceDefsFor([pq]);
      if (pq.indexOf("(select ") < 0 && pDefs.every((d) => d.indexOf("(select ") < 0)) bvPath.push(pq);
    }
    const { sliced: bvDefs } = sliceDefsFor([lemmaFact, ...bvPath, ...chainedConds]);
    const bvDefsClean = bvDefs.filter((d) => d.indexOf("(select ") < 0 && d.indexOf("zmm") < 0 && d.indexOf("ymm") < 0 && d.indexOf("xmm") < 0);
    outParts.push(
      pruneUnusedDecls([
        "(set-logic QF_BV)",
        ...headerDecls,
        ...bvPre.map((a) => "(assert " + a + ")"),
        ...bvInv.map((c) => "(assert " + c + ")"),
        ...bvDefsClean.map((d) => "(assert " + d + ")"),
        ...bvPath.map((p) => "(assert " + p + ")"),
        ...chainedConds.map((c) => "(assert " + c + ")"),
        "(assert (not " + lemmaFact + "))",
        "(check-sat)",
      ]),
    );
  };

  for (let sgIdx = 0; sgIdx < subGoals.length; sgIdx++) {
    const sg = subGoals[sgIdx] as string;
    const usesSk = sg.indexOf(sk) >= 0;
    // Fast path for 64-lane mask-split witness goals (`(=> (= ((_ extract k k) mask) #b1) (=> true (and <bounds> (= (select ...) ...))))`):
    // decouple the pure scalar bounds check into a ~5 ms `QF_BV`/`lia-fastpath` lemma and discharge the
    // byte-match implication with only the mask/load defs + vector/memory invariant equalities (~17 ms instead of ~3–5 s).
    if (!usesSk && preInvQf !== null && sg.startsWith("(=> (= ((_ extract ")) {
      const mLane = sg.match(/^\(=> (\(= \(\(_ extract (\d+) \2\) (t_\d+)\) #b1\)) \(=> true \(and (\(.+\))\)\)\)$/);
      if (mLane !== null) {
        const laneGuard = mLane[1] as string;
        const innerCjs = splitTopAnds("(and " + (mLane[4] as string) + ")");
        if (innerCjs.length >= 2) {
          const matchPart = innerCjs[innerCjs.length - 1] as string;
          const boundsCjs = innerCjs.slice(0, innerCjs.length - 1);
          const boundsPart = boundsCjs.length === 1 ? (boundsCjs[0] as string) : "(and " + boundsCjs.join(" ") + ")";
          if (
            boundsPart.indexOf("(select ") < 0 &&
            boundsPart.indexOf("zmm") < 0 &&
            boundsPart.indexOf("ymm") < 0 &&
            boundsPart.indexOf("xmm") < 0 &&
            matchPart.indexOf("(select ") >= 0
          ) {
            const { sliced: laneDefs, usedSyms: laneSyms } = sliceDefsFor([laneGuard, matchPart]);
            const laneInvEqs = splitTopAnds(preInvQf).filter((c) => {
              if (!c.startsWith("(= ")) return false;
              const sp = c.indexOf(" ", 3);
              if (sp <= 3) return false;
              const lhs = c.slice(3, sp);
              return (
                (lhs.indexOf("zmm") >= 0 || lhs.indexOf("ymm") >= 0 || lhs.indexOf("xmm") >= 0 || lhs.endsWith("_mem")) &&
                (laneSyms.has(lhs) || laneDefs.some((d) => d.indexOf(lhs) >= 0) || matchPart.indexOf(lhs) >= 0)
              );
            });
            emitPureScalarLemma(boundsPart);
            outParts.push(
              pruneUnusedDecls([
                "(set-logic QF_ABV)",
                ...headerDecls,
                ...laneInvEqs.map((c) => "(assert " + c + ")"),
                ...laneDefs.map((d) => "(assert " + d + ")"),
                "(assert " + boundsPart + ")",
                "(assert (not " + sg + "))",
                "(check-sat)",
              ]),
            );
            continue;
          }
        }
      }
    }
    const sgHasSelect =
      sg.indexOf("(select ") >= 0 ||
      pathNegExForalls.some((nef) => nef.raw.indexOf("(select ") >= 0) ||
      pathQf.some((p) => /\bew_\d+\b/.test(p) && p.indexOf("(select ") >= 0);
    const sgHasVec = sg.indexOf("zmm") >= 0 || sg.indexOf("ymm") >= 0 || sg.indexOf("xmm") >= 0 || sg.indexOf("_k") >= 0;
    const sgOnlySyms = !sgHasSelect ? sliceDefsFor([sg]).usedSyms : null;
    // For pure scalar subgoals (`!sgHasSelect && !sgHasVec`), drop vector-register equalities from
    // `preInvQf` / `preAssertsQf` (sound hypothesis weakening that keeps scalar BV queries at ~10 ms).
    let effectivePreInvQf = preInvQf;
    let effectivePreAssertsQf = preAssertsQf;
    if (!sgHasSelect && !sgHasVec && preInvQf !== null) {
      const sgHasMem = sg.indexOf("_mem") >= 0;
      const keptInv = splitTopAnds(preInvQf).filter(
        (c) => c.indexOf("zmm") < 0 && c.indexOf("ymm") < 0 && c.indexOf("xmm") < 0 && c.indexOf("_k") < 0 && c.indexOf("(select ") < 0 && (sgHasMem || c.indexOf("_mem") < 0),
      );
      effectivePreInvQf = keptInv.length === 0 ? "true" : keptInv.length === 1 ? (keptInv[0] as string) : "(and " + keptInv.join(" ") + ")";
      effectivePreAssertsQf = preAssertsQf.filter(
        (a) => a.indexOf("zmm") < 0 && a.indexOf("ymm") < 0 && a.indexOf("xmm") < 0 && a.indexOf("(select ") < 0 && (sgHasMem || a.indexOf("_mem") < 0),
      );
    }
    // Determine per-subgoal `bvor` chunk filter (sound hypothesis weakening: keep only the chunk mask
    // relevant to this subgoal's byte offset or mask-split bit, or none when covered by loop invariant).
    const partExtraChained: string[] = [];
    let dropOrPath = false;
    let keepOnlyLeafPath: string | null = null;
    let dropAllLeafPaths = false;
    if (bvorInfo !== null && bvorMode !== "none") {
      const isSgMaskSplit = sg.startsWith("(=> (= ((_ extract ") || (sg.startsWith("(=> (= ") && sg.indexOf("#x0000000000000000)") >= 0);
      if (bvorMode === "some_hit") {
        // `(not tb_or)` is redundant whenever a specific leaf hit `(not tb_i)` is on the path.
        dropOrPath = true;
        if (isSgMaskSplit) {
          for (let li = 0; li < bvorInfo.leaves.length; li++) {
            const lf = bvorInfo.leaves[li] as string;
            if (sg.indexOf(lf) >= 0) {
              const lp = bvorInfo.leafPaths.get(lf);
              if (lp !== undefined) keepOnlyLeafPath = lp.pathExpr;
              else dropAllLeafPaths = true;
              break;
            }
          }
        } else if (usesSk && (sg.indexOf("#x0000000000000100") >= 0 || sg.indexOf("(select tm_") >= 0)) {
          dropAllLeafPaths = true;
          if (invRangeHi !== null && sg.indexOf("#x0000000000000100") >= 0) {
            const skPfx = "(bvult " + sk + " ";
            const spIdx = sg.indexOf(skPfx);
            if (spIdx >= 0) {
              const cStart = spIdx + skPfx.length;
              const cEnd = sg.charCodeAt(cStart) === 0x28 ? findMatchingParenSmt(sg, cStart) + 1 : sg.indexOf(")", cStart);
              if (cEnd > cStart) {
                const prefixCap = sg.slice(cStart, cEnd).trim();
                const capFact = "(bvule " + prefixCap + " " + invRangeHi + ")";
                emitPureScalarLemma(capFact);
                partExtraChained.push(capFact);
              }
            }
          }
        } else if (!usesSk && sgHasSelect) {
          const ci = extractUnrollChunkInfo(sg);
          if (ci !== null) {
            if (ci.beforeLoopPtr || ci.chunkIdx >= bvorInfo.leaves.length) {
              dropAllLeafPaths = true;
              if (ci.beforeLoopPtr && invRangeHi !== null) {
                const bridgeFact =
                  ci.ptrDelta === 0
                    ? "(bvule " + ci.posExpr + " " + invRangeHi + ")"
                    : "(=> (bvult " + ci.jTerm + " " + ci.posExpr + ") (bvult " + ci.jTerm + " " + invRangeHi + "))";
                emitPureScalarLemma(bridgeFact);
                partExtraChained.push(bridgeFact);
              }
            } else {
              const lf = bvorInfo.leaves[ci.chunkIdx] as string;
              const lp = bvorInfo.leafPaths.get(lf);
              if (lp !== undefined && !lp.negated) keepOnlyLeafPath = lp.pathExpr;
              else dropAllLeafPaths = true;
            }
          }
        }
      } else if (bvorMode === "all_zero") {
        if (usesSk && (sg.indexOf("#x0000000000000100") >= 0 || sg.indexOf("(select tm_") >= 0)) {
          dropOrPath = true;
          dropAllLeafPaths = true;
          if (invRangeHi !== null && sg.indexOf("#x0000000000000100") >= 0) {
            const skPfx = "(bvult " + sk + " ";
            const spIdx = sg.indexOf(skPfx);
            if (spIdx >= 0) {
              const cStart = spIdx + skPfx.length;
              const cEnd = sg.charCodeAt(cStart) === 0x28 ? findMatchingParenSmt(sg, cStart) + 1 : sg.indexOf(")", cStart);
              if (cEnd > cStart) {
                const prefixCap = sg.slice(cStart, cEnd).trim();
                const capFact = "(bvule " + prefixCap + " " + invRangeHi + ")";
                emitPureScalarLemma(capFact);
                partExtraChained.push(capFact);
              }
            }
          }
        } else if (!usesSk && sgHasSelect) {
          const ci = extractUnrollChunkInfo(sg);
          if (ci !== null) {
            dropOrPath = true;
            dropAllLeafPaths = true;
            if (!ci.beforeLoopPtr && ci.chunkIdx >= 0 && ci.chunkIdx < bvorInfo.leaves.length) {
              const lf = bvorInfo.leaves[ci.chunkIdx] as string;
              const eqFact = bvorLeafChainedEq.get(lf);
              if (eqFact !== undefined) partExtraChained.push(eqFact);
            } else if (ci.beforeLoopPtr && invRangeHi !== null) {
              const bridgeFact = "(=> (bvult " + ci.jTerm + " " + ci.posExpr + ") (bvult " + ci.jTerm + " " + invRangeHi + "))";
              emitPureScalarLemma(bridgeFact);
              partExtraChained.push(bridgeFact);
            }
          }
        }
      }
    }
    // For pure non-memory subgoals (`!sgHasSelect`), omit `pathQf` predicates whose transitive
    // definitions pull in wide SIMD memory loads AND share no `t_*` symbol with `sg`
    // (sound hypothesis weakening that keeps `bsf`/`tzcnt` non-zero guards while stripping
    // irrelevant 512-byte `vpcmpeqb` array formulas from pure arithmetic/ranking/frame checks).
    const effectivePathQf: string[] = [];
    for (let pi = 0; pi < pathQf.length; pi++) {
      const pq = pathQf[pi] as string;
      if (dropOrPath && bvorInfo !== null && pq === bvorInfo.orPathExpr) continue;
      if (dropAllLeafPaths && bvorLeafPathExprSet.has(pq)) continue;
      if (keepOnlyLeafPath !== null && bvorLeafPathExprSet.has(pq) && pq !== keepOnlyLeafPath) continue;
      if (!sgHasSelect && sgOnlySyms !== null) {
        const { sliced: pDefs, usedSyms: pSyms } = sliceDefsFor([pq]);
        let hasWideMem = pq.indexOf("(select ") >= 0;
        let overlapsSg = false;
        for (const ps of pSyms) {
          if (sgOnlySyms.has(ps)) { overlapsSg = true; break; }
        }
        for (let di = 0; !hasWideMem && di < pDefs.length; di++) {
          const pd = pDefs[di] as string;
          if (pd.indexOf("(select ") >= 0 && pd.indexOf("(concat ") >= 0) hasWideMem = true;
        }
        if (hasWideMem && !overlapsSg) continue;
      }
      effectivePathQf.push(pq);
    }
    const sliceRoots: string[] = [sg, ...effectivePathQf, ...partExtraChained];
    if (sgHasSelect) {
      for (let h = 0; h < hypForalls.length; h++) sliceRoots.push((hypForalls[h] as { body: string }).body);
    }
    if (effectivePreInvQf !== null) sliceRoots.push(effectivePreInvQf);
    const { sliced: slicedDefs, usedSyms } = sliceDefsFor(sliceRoots);
    const isPureScalarNoVec =
      simdLoadSym === null &&
      bsfSym === null &&
      defs.every((d) => d.indexOf("xmm") < 0 && d.indexOf("ymm") < 0 && d.indexOf("zmm") < 0 && d.indexOf("_k") < 0);
    const activeDefs = isPureScalarNoVec && sgHasSelect && preInv === null ? defs : slicedDefs;
    const sgSelectAddrs: string[] = [];
    const sgSelectSeen = new Set<string>();
    collectSelectAddrs(activeDefs, sgSelectAddrs, sgSelectSeen, 96);
    collectSelectAddrs([sg], sgSelectAddrs, sgSelectSeen, 128);

    // Determine whether this sub-goal should be split into sound exhaustive BV/interval parts.
    const splitTargets: { goal: string; laneAddr: string | null; omitStore?: boolean; laneIdx?: number }[] = [];
    let bsfSplitBase: string | null = simdLoadBase;
    let bsfSplitStride = simdStride;
    let bsfChunkW = bsfBits <= 32 ? 32 : 64;
    if (bsfSym !== null) {
      let bsfOutSym = bsfSym;
      for (let d = 0; d < activeDefs.length; d++) {
        const df = activeDefs[d] as string;
        const mWrap = df.match(new RegExp("^\\(= (t_\\d+) \\(ite tb_\\d+ ubv_\\d+ " + bsfSym + "\\)\\)$"));
        if (mWrap !== null) {
          bsfOutSym = mWrap[1] as string;
          break;
        }
      }
      for (let d = 0; d < activeDefs.length; d++) {
        const df = activeDefs[d] as string;
        const mCb = df.match(new RegExp("^\\(= t_\\d+ \\(bvadd ([A-Za-z_][A-Za-z0-9_]*) (?:" + bsfSym + "|" + bsfOutSym + ")\\)\\)$"));
        if (mCb !== null) {
          let curBase = mCb[1] as string;
          let extraOff = 0;
          for (let hops = 0; hops < 8; hops++) {
            const bDef = activeDefs.find((x) => x.startsWith("(= " + curBase + " "));
            if (bDef === undefined) break;
            const mAdd = bDef.match(/^\(= t_\d+ \(bvadd ([A-Za-z_][A-Za-z0-9_]*) #x([0-9a-f]{16})\)\)$/);
            if (mAdd === null) break;
            const stepVal = parseInt((mAdd[2] as string).slice(-4), 16);
            if (stepVal <= 0 || stepVal > 128) break;
            curBase = mAdd[1] as string;
            extraOff += stepVal;
          }
          // Detect 32-bit vs 64-bit mask width (32-bit `vpmovmskb` zero-extended to 64-bit `bsf rax, rax` has stride 32).
          let chunkW = bsfBits <= 32 ? 32 : 64;
          const bsfDef = activeDefs.find((x) => x.startsWith("(= " + bsfSym + " "));
          if (bsfDef !== undefined) {
            const mIn = bsfDef.match(/\(\(_ extract 0 0\) (t_\d+)\)/);
            if (mIn !== null) {
              const inDef = activeDefs.find((x) => x.startsWith("(= " + (mIn[1] as string) + " "));
              if (inDef !== undefined && inDef.indexOf("(_ zero_extend 32)") >= 0) chunkW = 32;
            }
          }
          if (simdStride > 0 && simdStride < chunkW) chunkW = simdStride;
          if (extraOff + chunkW <= 128) {
            bsfSplitBase = curBase;
            bsfSplitStride = extraOff + chunkW;
            bsfChunkW = chunkW;
          }
          break;
        }
      }
    }
    if (bsfSym !== null && bsfSplitBase !== null && bsfSplitStride > 0 && usedSyms.has(bsfSym) && sg.indexOf("(select ") >= 0) {
      if (usesSk && hasGoalForall) {
        const skAddr =
          primaryPtr !== null && (sg.indexOf("(bvadd " + primaryPtr + " " + sk + ")") >= 0 || bsfSplitBase !== simdLoadBase)
            ? "(bvadd " + primaryPtr + " " + sk + ")"
            : sk;
        splitTargets.push({ goal: "(=> (bvult " + skAddr + " " + bsfSplitBase + ") " + sg + ")", laneAddr: null });
        for (let k = 0; k < bsfSplitStride; k++) {
          const rhs = k === 0 ? bsfSplitBase : "(bvadd " + bsfSplitBase + " " + bvHexLit(k, 64) + ")";
          splitTargets.push({ goal: "(=> (= " + skAddr + " " + rhs + ") " + sg + ")", laneAddr: rhs });
        }
        splitTargets.push({
          goal:
            "(=> (and (bvuge " + skAddr + " " + bsfSplitBase + ") (bvuge (bvsub " + skAddr + " " + bsfSplitBase + ") " + bvHexLit(bsfSplitStride, 64) + ")) " + sg + ")",
          laneAddr: null,
        });
      } else if (!usesSk) {
        const bsfLaneW = Math.min(bsfSplitStride, bsfChunkW);
        for (let k = 0; k < bsfLaneW; k++) {
          const rhs = k === 0 ? bsfSplitBase : "(bvadd " + bsfSplitBase + " " + bvHexLit(k, 64) + ")";
          splitTargets.push({ goal: "(=> (= " + bsfSym + " " + bvHexLit(k, bsfBits) + ") " + sg + ")", laneAddr: rhs });
        }
        splitTargets.push({ goal: "(=> (bvuge " + bsfSym + " " + bvHexLit(bsfLaneW, bsfBits) + ") " + sg + ")", laneAddr: null });
      }
    } else if (
      storeMemSym !== null &&
      storeBase !== null &&
      storeWidth > 0 &&
      usesSk &&
      hasGoalForall &&
      primaryPtr !== null &&
      sg.indexOf("(select " + storeMemSym + " ") >= 0 &&
      sg.indexOf("(bvadd " + primaryPtr + " " + sk + ")") >= 0
    ) {
      const skAddr = "(bvadd " + primaryPtr + " " + sk + ")";
      splitTargets.push({ goal: "(=> (bvult " + skAddr + " " + storeBase + ") " + sg + ")", laneAddr: null });
      for (let k = 0; k < storeWidth; k++) {
        const rhs = k === 0 ? storeBase : "(bvadd " + storeBase + " " + bvHexLit(k, 64) + ")";
        splitTargets.push({ goal: "(=> (= " + skAddr + " " + rhs + ") " + sg + ")", laneAddr: rhs, laneIdx: k });
      }
      splitTargets.push({
        goal:
          "(=> (and (bvuge " + skAddr + " " + storeBase + ") (bvuge (bvsub " + skAddr + " " + storeBase + ") " + bvHexLit(storeWidth, 64) + ")) " + sg + ")",
        laneAddr: null,
        omitStore: true,
      });
    } else if (
      bsfSym === null &&
      simdLoadSym !== null &&
      simdLoadBase !== null &&
      simdStride === 16 &&
      headerDecls.every((d) => d.indexOf("BitVec 256") < 0 && d.indexOf("BitVec 512") < 0) &&
      primaryPtr !== null &&
      sg.indexOf("(bvadd " + primaryPtr + " " + sk + ")") >= 0 &&
      sg.indexOf("(ite (bvule ") < 0 &&
      usedSyms.has(simdLoadSym) &&
      usesSk &&
      hasGoalForall &&
      sg.indexOf("(select ") >= 0
    ) {
      const skAddr =
        primaryPtr !== null && sg.indexOf("(bvadd " + primaryPtr + " " + sk + ")") >= 0
          ? "(bvadd " + primaryPtr + " " + sk + ")"
          : sk;
      splitTargets.push({ goal: "(=> (bvult " + skAddr + " " + simdLoadBase + ") " + sg + ")", laneAddr: null });
      for (let k = 0; k < simdStride; k++) {
        const rhs = k === 0 ? simdLoadBase : "(bvadd " + simdLoadBase + " " + bvHexLit(k, 64) + ")";
        splitTargets.push({ goal: "(=> (= " + skAddr + " " + rhs + ") " + sg + ")", laneAddr: rhs });
      }
      splitTargets.push({
        goal:
          "(=> (and (bvuge " + skAddr + " " + simdLoadBase + ") (bvuge (bvsub " + skAddr + " " + simdLoadBase + ") " + bvHexLit(simdStride, 64) + ")) " + sg + ")",
        laneAddr: null,
      });
    }
    const isSplit = splitTargets.length > 0;
    const isMaskSplit = !isSplit && (sg.startsWith("(=> (= ((_ extract ") || (sg.startsWith("(=> (= ") && sg.indexOf("#x0000000000000000)") >= 0));
    const emitTargets = isSplit ? splitTargets : [{ goal: sg, laneAddr: null }];

    for (let et = 0; et < emitTargets.length; et++) {
      const target = emitTargets[et] as { goal: string; laneAddr: string | null; omitStore?: boolean; laneIdx?: number };
      const targetGoal = target.goal;
      const omitSimdLoad =
        isSplit && target.laneAddr === null && simdLoadSym !== null && (usesSk || pathQf.length > 0);
      const omitStoreDef = target.omitStore === true && storeMemSym !== null;
      const lines: string[] = [pathNegExForalls.length > 0 ? "(set-logic AUFBV)" : "(set-logic QF_ABV)", ...headerDecls];
      if (usesSk) lines.push("(declare-const " + sk + " (_ BitVec 64))");
      const hasStackFrameInInv = effectivePreInvQf !== null && effectivePreInvQf.indexOf("_rsp") >= 0;
      const targetNeedsRsp =
        hasStackFrameInInv ||
        targetGoal.indexOf("rsp") >= 0 ||
        activeDefs.some((d) => d.indexOf("rsp") >= 0) ||
        hypForalls.some((hf) => hf.body.indexOf("rsp") >= 0);
      const targetNeedsVec =
        target.laneIdx !== undefined ||
        targetGoal.indexOf("xmm") >= 0 ||
        targetGoal.indexOf("ymm") >= 0 ||
        targetGoal.indexOf("zmm") >= 0;
      const targetIsPureLinear =
        !sgHasSelect &&
        !usesSk &&
        !targetNeedsVec &&
        targetGoal.indexOf("bvand") < 0 &&
        targetGoal.indexOf("bvor") < 0 &&
        targetGoal.indexOf("bvxor") < 0 &&
        targetGoal.indexOf("bvmul") < 0;
      const dropUnusedRsp = storeMemSym !== null && !targetNeedsRsp;
      for (let i = 0; i < effectivePreAssertsQf.length; i++) {
        const pa = effectivePreAssertsQf[i] as string;
        if (dropUnusedRsp && pa.indexOf("s0_rsp") >= 0) continue;
        lines.push("(assert " + pa + ")");
      }
      if (effectivePreInvQf !== null) {
        const defsUseVec = activeDefs.some((d) => d.indexOf("xmm") >= 0 || d.indexOf("ymm") >= 0 || d.indexOf("zmm") >= 0);
        const kept = splitTopAnds(effectivePreInvQf).filter((c) => {
          // Always drop auto-framed `(= sl_XX_xmmK ...)` for vector registers not referenced in defs or goal.
          const mVecFrame = c.match(/^\(= (sl_[0-9a-f]+_(?:xmm|ymm|zmm)\d+) /);
          if (mVecFrame !== null) {
            const vSym = mVecFrame[1] as string;
            if (targetGoal.indexOf(vSym) < 0 && !activeDefs.some((d) => d.indexOf(vSym) >= 0)) return false;
          }
          if (!defsUseVec && !targetNeedsVec && (c.indexOf("xmm") >= 0 || c.indexOf("ymm") >= 0 || c.indexOf("zmm") >= 0)) return false;
          if ((omitStoreDef || targetIsPureLinear) && c.indexOf("(select ") >= 0) return false;
          if (targetIsPureLinear && c.indexOf("bvand") >= 0) return false;
          if (dropUnusedRsp && c.indexOf("_rsp") >= 0) return false;
          return true;
        });
        if (kept.length > 0) lines.push("(assert " + (kept.length === 1 ? (kept[0] as string) : "(and " + kept.join(" ") + ")") + ")");
      }
      const omitSelectsInTail = isSplit && target.laneAddr === null && usesSk && hasGoalForall && bsfSym !== null;
      const wideVecSyms = new Set<string>();
      if (omitSelectsInTail) {
        for (let h = 0; h < headerDecls.length; h++) {
          const hd = headerDecls[h] as string;
          const mW = hd.match(/^\(declare-const (t_\d+) \(_ BitVec (?:128|256|512)\)\)$/);
          if (mW !== null) wideVecSyms.add(mW[1] as string);
        }
      }
      const droppedVecMemSyms = new Set<string>();
      for (let i = 0; i < activeDefs.length; i++) {
        const ad = activeDefs[i] as string;
        if (ad.startsWith("(= ")) {
          const sp = ad.indexOf(" ", 3);
          const sym = sp > 3 ? ad.slice(3, sp) : "";
          if (omitSelectsInTail && sym !== "" && sym !== bsfSym) {
            const rhs = ad.slice(sp + 1);
            let dropIt = rhs.indexOf("(select ") >= 0;
            if (!dropIt && droppedVecMemSyms.size > 0 && rhs.indexOf("zero_extend") < 0) {
              const toks = rhs.match(/\btb?_\d+\b/g);
              if (toks !== null) {
                for (let ti = 0; ti < toks.length; ti++) {
                  if (droppedVecMemSyms.has(toks[ti] as string)) {
                    dropIt = true;
                    break;
                  }
                }
              }
            }
            if (dropIt) {
              // Only propagate through wide vector temps (128/256/512-bit); once a scalar
              // bitmask (e.g. `t_7` from `vpcmpeqb`/`vpmovmskb`) is severed from memory,
              // keep every downstream scalar defining assertion (such as `(= t_8 (bvand t_7 t_7))`).
              if (wideVecSyms.has(sym)) droppedVecMemSyms.add(sym);
              continue;
            }
          }
          if (omitSimdLoad && (sym === simdLoadSym || simdLoadConsumers.has(sym))) continue;
          if (omitStoreDef && sym === storeMemSym) continue;
        }
        lines.push("(assert " + ad + ")");
      }
      for (let i = 0; i < effectivePathQf.length; i++) lines.push("(assert " + (effectivePathQf[i] as string) + ")");
      for (let i = 0; i < pathNegExForalls.length; i++) {
        const nef = pathNegExForalls[i] as { raw: string; varName: string; body: string };
        lines.push("(assert " + nef.raw + ")");
        const goalTemps = targetGoal.match(/\bt_\d+\b/g);
        if (goalTemps !== null) {
          const seen = new Set<string>();
          for (let g = 0; g < goalTemps.length && seen.size < 4; g++) {
            const gt = goalTemps[g] as string;
            if (seen.has(gt)) continue;
            seen.add(gt);
            lines.push("(assert " + substSmtSymbol(nef.body, nef.varName, gt) + ")");
          }
        }
      }
      for (let i = 0; i < chainedConds.length; i++) lines.push("(assert " + (chainedConds[i] as string) + ")");
      for (let i = 0; i < partExtraChained.length; i++) lines.push("(assert " + (partExtraChained[i] as string) + ")");
      for (let i = 0; i < hypForalls.length; i++) {
        const hf = hypForalls[i] as { varName: string; body: string };
        if (!hf.varName.startsWith("fa_")) {
          for (let h = 0; h < headerDecls.length; h++) {
            const mEw = (headerDecls[h] as string).match(/^\(declare-const (ew_\d+) \(_ BitVec 64\)\)$/);
            if (mEw !== null) {
              lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, mEw[1] as string) + ")");
            }
          }
          if (!isSplit && !isMaskSplit && sgHasSelect) {
            let unrollJTerm: string | null = null;
            if (!usesSk) {
              const unrollPfx = "(and (bvule #x0000000000000000 ";
              const uIdx = sg.indexOf(unrollPfx);
              if (uIdx >= 0) {
                const jStart = uIdx + unrollPfx.length;
                const jEnd = sg.charCodeAt(jStart) === 0x28
                  ? findMatchingParenSmt(sg, jStart) + 1
                  : sg.indexOf(")", jStart);
                if (jEnd > jStart) {
                  const cand = sg.slice(jStart, jEnd).trim();
                  if (cand.length > 0) unrollJTerm = cand;
                }
              }
            }
            if (unrollJTerm === null || witnesses.length <= 16) {
              for (let w = 0; w < witnesses.length && w < 16; w++) {
                lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, witnesses[w] as string) + ")");
              }
            }
            if (!usesSk && primaryPtr !== null) {
              const goalAddrs: string[] = [];
              collectSelectAddrs([sg], goalAddrs, new Set<string>(), 16);
              for (let a = 0; a < goalAddrs.length; a++) {
                const ga = goalAddrs[a] as string;
                const pfx = "(bvadd " + primaryPtr + " ";
                const off = ga.startsWith(pfx) && ga.endsWith(")") ? ga.slice(pfx.length, -1) : "(bvsub " + ga + " " + primaryPtr + ")";
                lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, off) + ")");
              }
            }
            // Also extract exact unrolled index `J` from `(and (bvule #x0000000000000000 <J>) (bvult <J> ...))`
            // so bodies reading `p[J + off1]` / `p[J + off2]` instantiate `hypForalls` at `J` directly.
            if (unrollJTerm !== null) {
              lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, unrollJTerm) + ")");
              const mStepJ = hf.body.match(new RegExp("\\(bvsub " + hf.varName + " ([A-Za-z_][A-Za-z0-9_]*)\\)"));
              if (mStepJ !== null) {
                const stepSym = mStepJ[1] as string;
                let cur = "(bvsub " + unrollJTerm + " " + stepSym + ")";
                for (let st = 0; st < 3; st++) {
                  lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, cur) + ")");
                  cur = "(bvsub " + cur + " " + stepSym + ")";
                }
              }
            }
          }
        } else if (sgHasSelect) {
          if (isSplit) {
            if (target.laneAddr !== null) {
              lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, target.laneAddr) + ")");
            }
            if (storeMemSym !== null && !omitStoreDef) {
              for (let a = 0; a < sgSelectAddrs.length; a++) {
                lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, sgSelectAddrs[a] as string) + ")");
              }
            }
          } else {
            for (let a = 0; a < sgSelectAddrs.length; a++) {
              lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, sgSelectAddrs[a] as string) + ")");
            }
          }
        }
        if (usesSk && (hf.varName.startsWith("fa_") || hasGoalForall || hasGoalExists)) {
          if (!hf.varName.startsWith("fa_") || !isSplit) {
            lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, sk) + ")");
            if (primaryPtr !== null) {
              const skIsOffset =
                !hf.varName.startsWith("fa_") &&
                sg.indexOf("(bvadd " + primaryPtr + " " + sk + ")") >= 0 &&
                hf.body.indexOf("(bvadd " + primaryPtr + " " + hf.varName + ")") >= 0;
              if (!skIsOffset) {
                lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, "(bvadd " + primaryPtr + " " + sk + ")") + ")");
                if (!hf.varName.startsWith("fa_")) {
                  lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, "(bvsub " + sk + " " + primaryPtr + ")") + ")");
                }
              }
              if (hf.varName.startsWith("sc_")) {
                // For `sc_*` relative-offset `forall`s `(select mem (bvadd base sc_N))`, instantiate `sc_N = (p + sk) - base`.
                const mRelBase = hf.body.match(new RegExp("\\(bvadd ([A-Za-z_][A-Za-z0-9_]*) " + hf.varName + "\\)"));
                if (mRelBase !== null && (mRelBase[1] as string) !== primaryPtr) {
                  const relBase = mRelBase[1] as string;
                  lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, "(bvsub (bvadd " + primaryPtr + " " + sk + ") " + relBase + ")") + ")");
                }
              }
              if (!hf.varName.startsWith("fa_")) {
                // For periodic recurrence `forall`s referencing `(bvsub qv step)` (e.g., overlapping wildcopy),
                // chain up to 3 backward steps `sk - step`, `sk - 2*step`, `sk - 3*step`.
                const mStep = hf.body.match(new RegExp("\\(bvsub " + hf.varName + " ([A-Za-z_][A-Za-z0-9_]*)\\)"));
                if (mStep !== null) {
                  const stepSym = mStep[1] as string;
                  let cur = "(bvsub " + sk + " " + stepSym + ")";
                  for (let st = 0; st < 3; st++) {
                    lines.push("(assert " + substSmtSymbol(hf.body, hf.varName, cur) + ")");
                    cur = "(bvsub " + cur + " " + stepSym + ")";
                  }
                }
              }
            }
          }
        }
      }
      lines.push("(assert (not " + targetGoal + "))");
      lines.push("(check-sat)");
      const hasWideVecDecl = headerDecls.some(
        (d) => d.indexOf("BitVec 512") >= 0 || d.indexOf("BitVec 256") >= 0 || d.indexOf("BitVec 128") >= 0,
      );
      if (storeMemSym !== null || hasWideVecDecl) {
        // Prune unused `(declare-const ...)` lines on memory-store and SIMD kernels so pure 64-bit
        // QF_AUFBV parts without vector assertions can discharge in milliseconds via `lia-fastpath`.
        outParts.push(pruneUnusedDecls(lines));
      } else {
        outParts.push(lines);
      }
    }
  }
  return outParts;
}

function buildVpmovmskbBsfChainedParts(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  preInv: string | null,
  defs: readonly string[],
  path: readonly string[],
  goal: string,
): string[][] | null {
  if (preInv === null || goal.indexOf("(forall ") < 0) return null;
  const defBySym = new Map<string, string>();
  const rhsBySym = new Map<string, string>();
  for (let i = 0; i < defs.length; i++) {
    const df = defs[i] as string;
    if (df.startsWith("(= ") && df.endsWith(")")) {
      const sp = df.indexOf(" ", 3);
      if (sp > 3) {
        const sym = df.slice(3, sp);
        defBySym.set(sym, df);
        rhsBySym.set(sym, df.slice(sp + 1, df.length - 1));
      }
    }
  }
  let bsfSym: string | null = null;
  let zextSym: string | null = null;
  let mLast: string | null = null;
  for (const [sym, rhs] of rhsBySym.entries()) {
    if (rhs.startsWith("(ite (= ((_ extract 0 0) ") && rhs.indexOf("#x0000000000000000 (ite (= ((_ extract 1 1) ") >= 0) {
      const mIn = rhs.match(/^\(ite \(= \(\(_ extract 0 0\) (t_\d+)\) #b1\)/);
      if (mIn !== null) {
        const zs = mIn[1] as string;
        const zRhs = rhsBySym.get(zs);
        const mZ = zRhs !== undefined ? zRhs.match(/^\(\(_ zero_extend 32\) (t_\d+)\)$/) : null;
        if (mZ !== null) {
          bsfSym = sym;
          zextSym = zs;
          mLast = mZ[1] as string;
          break;
        }
      }
    }
  }
  if (bsfSym === null || zextSym === null || mLast === null) return null;

  let bsfOutSym = bsfSym;
  let bsfZeroFlag: string | null = null;
  for (const [sym, rhs] of rhsBySym.entries()) {
    const mW = rhs.match(new RegExp("^\\(ite (tb_\\d+) ubv_\\d+ " + bsfSym + "\\)$"));
    if (mW !== null) {
      bsfOutSym = sym;
      bsfZeroFlag = mW[1] as string;
      break;
    }
  }
  let outPtrSym: string | null = null;
  let chunkBaseSym: string | null = null;
  for (const [sym, rhs] of rhsBySym.entries()) {
    const mOut = rhs.match(new RegExp("^\\(bvadd ([A-Za-z_][A-Za-z0-9_]*) (?:" + bsfSym + "|" + bsfOutSym + ")\\)$"));
    if (mOut !== null) {
      outPtrSym = sym;
      chunkBaseSym = mOut[1] as string;
      break;
    }
  }
  if (outPtrSym === null || chunkBaseSym === null) return null;

  const chunkBaseChainDefs: string[] = [];
  let rootBase = chunkBaseSym;
  let extraOff = 0;
  for (let hops = 0; hops < 4; hops++) {
    const bDef = defBySym.get(rootBase);
    if (bDef === undefined) break;
    const mAdd = bDef.match(/^\(= t_\d+ \(bvadd ([A-Za-z_][A-Za-z0-9_]*) #x([0-9a-f]{16})\)\)$/);
    if (mAdd === null) break;
    const stepVal = parseInt((mAdd[2] as string).slice(-4), 16);
    if (stepVal !== 32) break;
    chunkBaseChainDefs.unshift(bDef);
    rootBase = mAdd[1] as string;
    extraOff += stepVal;
  }
  const numChunks = extraOff / 32 + 1;
  if (numChunks < 1 || numChunks > 4) return null;

  type ChunkInfo = {
    maskSym: string;
    vAndSym: string;
    cmp1Sym: string;
    or1Sym: string;
    load1Sym: string;
    base1: string;
    ymmM1: string;
    ymmB1: string;
    cmp2Sym: string;
    or2Sym: string;
    load2Sym: string;
    base2: string;
    ymmM2: string;
    ymmB2: string;
  };
  const chunks: ChunkInfo[] = [];
  let combinedMaskSym: string | null = null;
  for (let i = 0; i < defs.length; i++) {
    const df = defs[i] as string;
    if (!df.startsWith("(= ")) continue;
    const sp = df.indexOf(" ", 3);
    if (sp < 0) continue;
    const sym = df.slice(3, sp);
    const rhs = df.slice(sp + 1, df.length - 1);
    const mPm = rhs.match(/\(\(_ extract 7 7\) (t_\d+)\)+$/);
    if (mPm === null || rhs.indexOf("((_ extract 255 255) ") < 0) continue;
    const vSym = mPm[1] as string;
    const vRhs = rhsBySym.get(vSym);
    if (vRhs === undefined) continue;
    const mAnd = vRhs.match(/^\(bvand (t_\d+) (t_\d+)\)$/);
    if (mAnd === null) {
      if (vRhs.startsWith("(bvor ")) combinedMaskSym = sym;
      continue;
    }
    const cmp1Sym = mAnd[1] as string;
    const cmp2Sym = mAnd[2] as string;
    const parseCmp = (cSym: string): { orSym: string; loadSym: string; base: string; ymmM: string; ymmB: string } | null => {
      const cRhs = rhsBySym.get(cSym);
      if (cRhs === undefined) return null;
      const mC = cRhs.match(/\(ite \(= \(\(_ extract 7 0\) (t_\d+)\) \(\(_ extract 7 0\) ([A-Za-z_][A-Za-z0-9_]*)\)\) #xff #x00\)+$/);
      if (mC === null) return null;
      const orSym = mC[1] as string;
      const ymmB = mC[2] as string;
      const orRhs = rhsBySym.get(orSym);
      if (orRhs === undefined) return null;
      const mOr = orRhs.match(/^\(bvor ([A-Za-z_][A-Za-z0-9_]*) (t_\d+)\)$/);
      if (mOr === null) return null;
      const ymmM = mOr[1] as string;
      const loadSym = mOr[2] as string;
      const loadRhs = rhsBySym.get(loadSym);
      if (loadRhs === undefined) return null;
      const mBase = loadRhs.match(/\(select s0_mem ([A-Za-z_][A-Za-z0-9_]*)\)+$/);
      if (mBase === null) return null;
      return { orSym, loadSym, base: mBase[1] as string, ymmM, ymmB };
    };
    const p1 = parseCmp(cmp1Sym);
    const p2 = parseCmp(cmp2Sym);
    if (p1 === null || p2 === null) return null;
    chunks.push({
      maskSym: sym,
      vAndSym: vSym,
      cmp1Sym,
      or1Sym: p1.orSym,
      load1Sym: p1.loadSym,
      base1: p1.base,
      ymmM1: p1.ymmM,
      ymmB1: p1.ymmB,
      cmp2Sym,
      or2Sym: p2.orSym,
      load2Sym: p2.loadSym,
      base2: p2.base,
      ymmM2: p2.ymmM,
      ymmB2: p2.ymmB,
    });
  }
  if (chunks.length !== numChunks || (chunks[chunks.length - 1] as ChunkInfo).maskSym !== mLast) return null;

  const c0 = chunks[0] as ChunkInfo;
  const splatRegs = [c0.ymmB1, c0.ymmB2, c0.ymmM1, c0.ymmM2];
  const splatCjs: string[] = [];
  const splatS0Reg = new Map<string, string>();
  const scalarPreInvCjs: string[] = [];
  const hypForalls: { varName: string; body: string }[] = [];
  const preInvAll: string[] = [];
  const preStack: string[] = [preInv];
  while (preStack.length > 0) {
    const cur = preStack.pop() as string;
    const parts = splitTopAnds(cur);
    if (parts.length > 1) {
      for (let pi = parts.length - 1; pi >= 0; pi--) preStack.push(parts[pi] as string);
    } else {
      preInvAll.push(cur);
    }
  }
  for (let i = 0; i < preInvAll.length; i++) {
    const cj = preInvAll[i] as string;
    if (cj === "(= s0_mem s0_mem)") continue;
    if (cj.indexOf("(forall ") >= 0) {
      const fIdx = cj.indexOf("(forall ");
      const p = parseQuantBv64At(cj, fIdx);
      if (p !== null && p.kind === "forall" && fIdx === 0 && p.endIdx === cj.length - 1) {
        hypForalls.push({ varName: p.varName, body: p.body });
      }
      continue;
    }
    let isSplat = false;
    for (let s = 0; s < splatRegs.length; s++) {
      const sr = splatRegs[s] as string;
      if (cj.startsWith("(= " + sr + " (concat ")) {
        const mS0 = cj.match(/(s0_ymm\d+)\)+$/);
        if (mS0 === null) return null;
        splatS0Reg.set(sr, mS0[1] as string);
        splatCjs.push(cj);
        isSplat = true;
        break;
      }
    }
    if (!isSplat && cj.indexOf("ymm") < 0 && cj.indexOf("xmm") < 0) {
      // Skip unused register frames (`sl_XX_rbx..r15`, `sl_XX_r11`, `sl_XX_r8` when unused in path) to keep per-lane queries tiny.
      const mFrame = cj.match(/^\(= (sl_[0-9a-f]+_(?:rbx|rcx|rbp|r9|r10|r11|r12|r14|r15)) /);
      if (mFrame === null || goal.indexOf(mFrame[1] as string) >= 0) {
        scalarPreInvCjs.push(cj);
      }
    }
  }
  if (splatS0Reg.size !== 4) return null;

  const pathQf: string[] = [];
  for (let i = 0; i < path.length; i++) {
    const pk = path[i] as string;
    if (pk.indexOf("(forall ") >= 0 || pk.indexOf("(exists ") >= 0) return null;
    pathQf.push(pk);
  }
  let primaryPtr: string | null = null;
  for (let i = 0; i < preAsserts.length; i++) {
    const mP = (preAsserts[i] as string).match(/^\(not \(= ([A-Za-z_][A-Za-z0-9_]*) #x0000000000000000\)\)$/);
    if (mP !== null) {
      primaryPtr = mP[1] as string;
      break;
    }
  }
  if (primaryPtr === null) return null;

  const makePart = (asserts: readonly string[], goalExpr: string, extraDecls: readonly string[] = []): string[] => {
    const bodyText = asserts.join("\n") + "\n" + goalExpr;
    const out: string[] = ["(set-logic QF_ABV)", "(set-option :produce-models false)"];
    const used = new Set<string>();
    const toks = bodyText.match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g);
    if (toks !== null) {
      for (let i = 0; i < toks.length; i++) used.add(toks[i] as string);
    }
    for (let i = 0; i < headerDecls.length; i++) {
      const hd = headerDecls[i] as string;
      const mD = hd.match(/^\(declare-const ([A-Za-z_][A-Za-z0-9_]*) /);
      if (mD !== null && used.has(mD[1] as string)) out.push(hd);
    }
    for (let i = 0; i < extraDecls.length; i++) out.push(extraDecls[i] as string);
    for (let i = 0; i < asserts.length; i++) out.push("(assert " + (asserts[i] as string) + ")");
    out.push("(assert (not " + goalExpr + "))");
    out.push("(check-sat)");
    return out;
  };
  const collectDepsFor = (roots: readonly string[], stopAt: ReadonlySet<string>): string[] => {
    const needed = new Set<string>();
    const stack: string[] = [...roots];
    while (stack.length > 0) {
      const sym = stack.pop() as string;
      if (needed.has(sym) || stopAt.has(sym)) continue;
      const rhs = rhsBySym.get(sym);
      if (rhs === undefined) continue;
      needed.add(sym);
      const toks = rhs.match(/\btb?_\d+\b/g);
      if (toks !== null) {
        for (let i = 0; i < toks.length; i++) {
          const tk = toks[i] as string;
          if (!needed.has(tk) && !stopAt.has(tk) && rhsBySym.has(tk)) stack.push(tk);
        }
      }
    }
    const ordered: string[] = [];
    for (let i = 0; i < defs.length; i++) {
      const df = defs[i] as string;
      if (!df.startsWith("(= ")) continue;
      const sp = df.indexOf(" ", 3);
      if (sp > 3 && needed.has(df.slice(3, sp))) ordered.push(df);
    }
    return ordered;
  };
  const stopAtLoads = new Set<string>();
  for (let c = 0; c < chunks.length; c++) {
    const ch = chunks[c] as ChunkInfo;
    stopAtLoads.add(ch.load1Sym);
    stopAtLoads.add(ch.load2Sym);
    stopAtLoads.add(ch.or1Sym);
    stopAtLoads.add(ch.or2Sym);
    stopAtLoads.add(ch.cmp1Sym);
    stopAtLoads.add(ch.cmp2Sym);
    stopAtLoads.add(ch.vAndSym);
  }

  const outParts: string[][] = [];

  // Lemma 0: prove each zero chunk `m_c == 0`, `mLast != 0`, `bsfOutSym < 32`, `bsfOutSym == bsfSym`.
  const zeroMaskLemmas: string[] = [];
  for (let c = 0; c < chunks.length - 1; c++) {
    zeroMaskLemmas.push("(= " + (chunks[c] as ChunkInfo).maskSym + " #x00000000)");
  }
  const lastNonZeroLemma = "(not (= " + mLast + " #x00000000))";
  const bsfBoundLemma = "(bvult " + bsfOutSym + " #x0000000000000020)";
  const bsfEqLemma = "(= " + bsfOutSym + " " + bsfSym + ")";
  {
    const l0Roots: string[] = [bsfOutSym, bsfSym, zextSym, mLast];
    if (bsfZeroFlag !== null) l0Roots.push(bsfZeroFlag);
    if (combinedMaskSym !== null) l0Roots.push(combinedMaskSym);
    for (let c = 0; c < chunks.length; c++) l0Roots.push((chunks[c] as ChunkInfo).maskSym);
    for (let p = 0; p < pathQf.length; p++) {
      const toks = (pathQf[p] as string).match(/\btb?_\d+\b/g);
      if (toks !== null) for (let t = 0; t < toks.length; t++) l0Roots.push(toks[t] as string);
    }
    const l0Deps = collectDepsFor(l0Roots, stopAtLoads);
    for (let z = 0; z < zeroMaskLemmas.length; z++) {
      outParts.push(makePart([...l0Deps, ...pathQf], zeroMaskLemmas[z] as string));
    }
    outParts.push(makePart([...l0Deps, ...pathQf], lastNonZeroLemma));
    outParts.push(makePart([...l0Deps, ...pathQf, lastNonZeroLemma], bsfBoundLemma));
    outParts.push(makePart([...l0Deps, ...pathQf, lastNonZeroLemma], bsfEqLemma));
  }

  // Lemma 1: prove all 32 lanes of the 4 splat byte equalities in 1 combined part.
  const splatLaneLemmas: string[] = [];
  for (let j = 0; j < 32; j++) {
    const hi = String(j * 8 + 7);
    const lo = String(j * 8);
    const eqs: string[] = [];
    for (let s = 0; s < splatRegs.length; s++) {
      const sr = splatRegs[s] as string;
      const s0r = splatS0Reg.get(sr) as string;
      eqs.push("(= ((_ extract " + hi + " " + lo + ") " + sr + ") ((_ extract 7 0) " + s0r + "))");
    }
    splatLaneLemmas.push("(and " + eqs.join(" ") + ")");
  }
  outParts.push(makePart(splatCjs, "(and " + splatLaneLemmas.join(" ") + ")"));

  // Lemma 2: prove all 32 `bsf` bit implications (`j < bsfOutSym => bit_j == 0` and `bsfSym == j => bit_j == 1`) in 1 part.
  const bsfLaneLtLemmas: string[] = [];
  const bsfLaneEqLemmas: string[] = [];
  {
    const bsfDefs: string[] = [];
    for (const s of [zextSym, bsfSym, bsfZeroFlag, bsfOutSym !== bsfSym ? bsfOutSym : null]) {
      if (s !== null) {
        const d = defBySym.get(s);
        if (d !== undefined) bsfDefs.push(d);
      }
    }
    const allBsfLms: string[] = [];
    for (let j = 0; j < 32; j++) {
      const jHex = bv64Int(j);
      const jStr = String(j);
      const ltLm = "(=> (bvult " + jHex + " " + bsfOutSym + ") (= ((_ extract " + jStr + " " + jStr + ") " + mLast + ") #b0))";
      const eqLm = "(=> (= " + bsfSym + " " + jHex + ") (= ((_ extract " + jStr + " " + jStr + ") " + mLast + ") #b1))";
      bsfLaneLtLemmas.push(ltLm);
      bsfLaneEqLemmas.push(eqLm);
      allBsfLms.push(ltLm, eqLm);
    }
    outParts.push(makePart([...bsfDefs, lastNonZeroLemma, bsfEqLemma], "(and " + allBsfLms.join(" ") + ")"));
  }

  // Lemma 3: for each chunk `c`, prove all 32 lane equivalences (`bit_j(m_c) <=> byte-pair match`) in 1 part per chunk.
  const chunkLaneLemmas: string[][] = [];
  for (let c = 0; c < chunks.length; c++) {
    const ch = chunks[c] as ChunkInfo;
    const chDefs: string[] = [];
    for (const s of [ch.load1Sym, ch.or1Sym, ch.cmp1Sym, ch.load2Sym, ch.or2Sym, ch.cmp2Sym, ch.vAndSym, ch.maskSym]) {
      const d = defBySym.get(s);
      if (d !== undefined) chDefs.push(d);
    }
    const lanes: string[] = [];
    for (let j = 0; j < 32; j++) {
      const hi = String(j * 8 + 7);
      const lo = String(j * 8);
      const jStr = String(j);
      const a1 = j === 0 ? ch.base1 : "(bvadd " + ch.base1 + " " + bv64Int(j) + ")";
      const a2 = j === 0 ? ch.base2 : "(bvadd " + ch.base2 + " " + bv64Int(j) + ")";
      const lm =
        "(= (= ((_ extract " + jStr + " " + jStr + ") " + ch.maskSym + ") #b1) " +
        "(and (= (bvor (select s0_mem " + a1 + ") ((_ extract " + hi + " " + lo + ") " + ch.ymmM1 + ")) ((_ extract " + hi + " " + lo + ") " + ch.ymmB1 + ")) " +
        "(= (bvor (select s0_mem " + a2 + ") ((_ extract " + hi + " " + lo + ") " + ch.ymmM2 + ")) ((_ extract " + hi + " " + lo + ") " + ch.ymmB2 + "))))";
      lanes.push(lm);
    }
    outParts.push(makePart(chDefs, "(and " + lanes.join(" ") + ")"));
    chunkLaneLemmas.push(lanes);
  }

  const outPtrDef = defBySym.get(outPtrSym) as string;
  const scalarPath = pathQf.filter((p) => {
    const mTb = p.match(/^\(not (tb_\d+)\)$/) ?? p.match(/^(tb_\d+)$/);
    if (mTb === null) return false;
    const tbDef = defBySym.get(mTb[1] as string);
    return tbDef !== undefined && tbDef.indexOf("bvult") >= 0;
  });
  const scalarPathDeps = collectDepsFor(
    scalarPath.map((p) => (p.startsWith("(not ") ? p.slice(5, p.length - 1) : p)),
    stopAtLoads,
  );
  const scalarPreAsserts = preAsserts.filter(
    (a) => a.indexOf("s0_rsp") < 0 && a.indexOf("s0_rbp") < 0 && a.indexOf("s0_rsi") < 0 && a.indexOf("s0_r8") < 0,
  );
  const scalarBaseAsserts = [
    ...scalarPreAsserts,
    ...scalarPreInvCjs.filter((c) => c.indexOf("_r8 ") < 0 || scalarPathDeps.some((d) => d.indexOf("_r8") >= 0)),
    ...chunkBaseChainDefs,
    outPtrDef,
    ...scalarPathDeps,
    ...scalarPath,
    bsfBoundLemma,
    bsfEqLemma,
  ];

  const conjuncts = splitTopAnds(goal);
  for (let i = 0; i < conjuncts.length; i++) {
    const cj = conjuncts[i] as string;
    const fIdx = cj.indexOf("(forall ");
    if (fIdx === 0) {
      const parsed = parseQuantBv64At(cj, 0);
      if (parsed === null || parsed.kind !== "forall" || parsed.endIdx !== cj.length - 1) return null;
      const sk = "sk_0";
      const skDecl = "(declare-const " + sk + " (_ BitVec 64))";
      const sg = substSmtSymbol(parsed.body, parsed.varName, sk);
      const skAddr = "(bvadd " + primaryPtr + " " + sk + ")";
      const totalStride = numChunks * 32;
      const preHyps: string[] = [];
      for (let h = 0; h < hypForalls.length; h++) {
        const hf = hypForalls[h] as { varName: string; body: string };
        preHyps.push(substSmtSymbol(hf.body, hf.varName, sk));
      }
      outParts.push(makePart([...scalarBaseAsserts, ...preHyps], "(=> (bvult " + skAddr + " " + rootBase + ") " + sg + ")", [skDecl]));
      for (let k = 0; k < totalStride; k++) {
        const cIdx = Math.floor(k / 32);
        const jIdx = k % 32;
        const ch = chunks[cIdx] as ChunkInfo;
        const rhs = k === 0 ? rootBase : "(bvadd " + rootBase + " " + bv64Int(k) + ")";
        const laneAsserts: string[] = [...scalarBaseAsserts];
        const b1Def = defBySym.get(ch.base1);
        const b2Def = defBySym.get(ch.base2);
        if (b1Def !== undefined) laneAsserts.push(b1Def);
        if (b2Def !== undefined) laneAsserts.push(b2Def);
        laneAsserts.push(splatLaneLemmas[jIdx] as string);
        laneAsserts.push((chunkLaneLemmas[cIdx] as string[])[jIdx] as string);
        if (cIdx < numChunks - 1) {
          laneAsserts.push(zeroMaskLemmas[cIdx] as string);
        } else {
          laneAsserts.push(bsfLaneLtLemmas[jIdx] as string);
        }
        outParts.push(makePart(laneAsserts, "(=> (= " + skAddr + " " + rhs + ") " + sg + ")", [skDecl]));
      }
      const tailAsserts = scalarBaseAsserts.filter(
        (a) => a.indexOf("s0_rdx") < 0 && a.indexOf("s0_r13") < 0 && a.indexOf("_rsi ") < 0 && a !== bsfEqLemma,
      );
      const tailCond =
        "(and (bvuge " + skAddr + " " + rootBase + ") (bvuge (bvsub " + skAddr + " " + rootBase + ") " + bv64Int(totalStride) + "))";
      const tailFullGoal = "(=> " + tailCond + " " + sg + ")";
      let emittedTailSplit = false;
      if (sg.startsWith("(=> (")) {
        const gEnd = findMatchingParenSmt(sg, 4);
        if (gEnd > 4) {
          const sgGuard = sg.slice(4, gEnd + 1);
          if (sgGuard.indexOf("(select ") < 0 && sgGuard.indexOf("ymm") < 0) {
            const tailContraGoal = "(=> " + tailCond + " (not " + sgGuard + "))";
            outParts.push(makePart(tailAsserts, tailContraGoal, [skDecl]));
            outParts.push(makePart([tailContraGoal], tailFullGoal, [skDecl]));
            emittedTailSplit = true;
          }
        }
      }
      if (!emittedTailSplit) {
        outParts.push(makePart(tailAsserts, tailFullGoal, [skDecl]));
      }
    } else if (cj.indexOf("(select ") >= 0) {
      const lastCh = chunks[numChunks - 1] as ChunkInfo;
      const b1Def = defBySym.get(lastCh.base1);
      const b2Def = defBySym.get(lastCh.base2);
      // Extract `(bvult (bvsub outPtr primaryPtr) lenSym)` if present in `cj` and prove it once as a
      // pure `QF_BV` lemma (discharged by `lia-fastpath` in ~15ms), so all 32 `bsf` match parts drop
      // `r8`/`r12` bounds and solve in ~30ms each!
      const mOutLt = cj.match(new RegExp("\\(bvult \\(bvsub " + outPtrSym + " " + primaryPtr + "\\) ([A-Za-z_][A-Za-z0-9_]*)\\)"));
      const outLtLemma = mOutLt !== null ? mOutLt[0] : null;
      if (outLtLemma !== null) {
        outParts.push(makePart(scalarBaseAsserts, outLtLemma));
      }
      const matchBase =
        outLtLemma !== null
          ? [
              ...scalarBaseAsserts.filter(
                (a) =>
                  a.indexOf("_r8") < 0 &&
                  a.indexOf("s0_r12") < 0 &&
                  a.indexOf("bvult") < 0 &&
                  a.indexOf("bvule") < 0 &&
                  a.indexOf("bvuge") < 0,
              ),
              outLtLemma,
            ]
          : scalarBaseAsserts;
      for (let j = 0; j < 32; j++) {
        const laneAsserts: string[] = [...matchBase];
        if (b1Def !== undefined) laneAsserts.push(b1Def);
        if (b2Def !== undefined) laneAsserts.push(b2Def);
        laneAsserts.push(splatLaneLemmas[j] as string);
        laneAsserts.push(bsfLaneEqLemmas[j] as string);
        laneAsserts.push((chunkLaneLemmas[numChunks - 1] as string[])[j] as string);
        outParts.push(makePart(laneAsserts, "(=> (= " + bsfSym + " " + bv64Int(j) + ") " + cj + ")"));
      }
      outParts.push(makePart(scalarBaseAsserts, "(=> (bvuge " + bsfSym + " #x0000000000000020) " + cj + ")"));
    } else {
      outParts.push(makePart(scalarBaseAsserts, cj));
    }
  }
  return outParts;
}

function buildVpshufbLutChainedParts(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  preInv: string | null,
  defs: readonly string[],
  path: readonly string[],
  goal: string,
): string[][] | null {
  if (preInv !== null) return null;
  const lutByPtr = new Map<string, { zmm: string; preAssert: string }>();
  for (let i = 0; i < preAsserts.length; i++) {
    const a = preAsserts[i] as string;
    const m = a.match(/^\(= (s0_zmm\d+) \(\(_ repeat 4\) \(concat \(select s0_mem \(bvadd (p_lut_\d+) #x000000000000000f\)\)/);
    if (m !== null) {
      lutByPtr.set(m[2] as string, { zmm: m[1] as string, preAssert: a });
    }
  }
  if (lutByPtr.size < 2) return null;

  const defBySym = new Map<string, { raw: string; rhs: string }>();
  const vpshufbByZmm = new Map<string, { sym: string; nibSyms: string[]; loadDeps: string[] }>();
  const vpshufbSyms = new Set<string>();
  for (let i = 0; i < defs.length; i++) {
    const d = defs[i] as string;
    if (!d.startsWith("(= ") || !d.endsWith(")")) continue;
    const sp = d.indexOf(" ", 3);
    if (sp <= 3) continue;
    const sym = d.slice(3, sp);
    const rhs = d.slice(sp + 1, d.length - 1);
    defBySym.set(sym, { raw: d, rhs });
  }
  for (const [, lutInfo] of lutByPtr.entries()) {
    for (const [sym, d] of defBySym.entries()) {
      if (d.rhs.length > 20000 && d.rhs.indexOf(lutInfo.zmm) >= 0) {
        const toks = d.rhs.match(/\bt_\d+\b/g);
        if (toks === null) continue;
        const uniq: string[] = [];
        const seen = new Set<string>();
        for (let k = 0; k < toks.length; k++) {
          const tk = toks[k] as string;
          if (!seen.has(tk)) { seen.add(tk); uniq.push(tk); }
        }
        if (uniq.length !== 64) continue;
        const nibSyms = uniq.reverse();
        const depSet = new Set<string>();
        const depQ: string[] = [...nibSyms];
        while (depQ.length > 0) {
          const s = depQ.pop() as string;
          if (depSet.has(s)) continue;
          const sd = defBySym.get(s);
          if (sd === undefined) continue;
          depSet.add(s);
          const sub = sd.rhs.match(/\btb?_\d+\b/g);
          if (sub !== null) {
            for (let j = 0; j < sub.length; j++) depQ.push(sub[j] as string);
          }
        }
        const loadDeps: string[] = [];
        for (let i = 0; i < defs.length; i++) {
          const df = defs[i] as string;
          const sp = df.startsWith("(= ") ? df.indexOf(" ", 3) : -1;
          if (sp > 3 && depSet.has(df.slice(3, sp))) loadDeps.push(df);
        }
        vpshufbByZmm.set(lutInfo.zmm, { sym, nibSyms, loadDeps });
        vpshufbSyms.add(sym);
        break;
      }
    }
  }
  if (vpshufbByZmm.size < 2) return null;

  const conjuncts = splitTopAnds(goal);
  let quantConj: string | null = null;
  const plainConjs: string[] = [];
  for (let i = 0; i < conjuncts.length; i++) {
    const c = conjuncts[i] as string;
    if (c.indexOf("(exists ((") >= 0) {
      if (quantConj !== null) return null;
      quantConj = c;
    } else {
      plainConjs.push(c);
    }
  }
  if (quantConj === null) return null;
  const exIdx = quantConj.indexOf("(exists ((");
  const parsedEx = parseQuantBv64At(quantConj, exIdx);
  if (parsedEx === null || parsedEx.kind !== "exists") return null;
  if (!quantConj.startsWith("(= ") || parsedEx.endIdx + 1 !== quantConj.length - 1) return null;
  const flagTerm = quantConj.slice(3, exIdx).trim();
  const mFlag = flagTerm.match(/^\(not \(= (t_\d+) #x0000000000000000\)\)$/);
  if (mFlag === null) return null;
  const maskSym = mFlag[1] as string;
  if (!parsedEx.body.startsWith("(and (and (bvule #x0000000000000000 " + parsedEx.varName + ") (bvult " + parsedEx.varName + " #x0000000000000040)) ")) {
    return null;
  }

  const lutEntries: { ptr: string; zmm: string; preAssert: string; vpshufbSym: string; nibSyms: string[]; loadDeps: string[]; nibExpr: string }[] = [];
  for (const [ptr, lutInfo] of lutByPtr.entries()) {
    const vp = vpshufbByZmm.get(lutInfo.zmm);
    if (vp === undefined) return null;
    const needle = "(select s0_mem (bvadd " + ptr + " ((_ zero_extend 56) ";
    const pIdx = parsedEx.body.indexOf(needle);
    if (pIdx < 0) return null;
    const eStart = pIdx + needle.length;
    const eEnd = parsedEx.body.charCodeAt(eStart) === 0x28
      ? findMatchingParenSmt(parsedEx.body, eStart) + 1
      : parsedEx.body.indexOf(")", eStart);
    if (eEnd <= eStart) return null;
    const nibExpr = parsedEx.body.slice(eStart, eEnd).trim();
    lutEntries.push({ ptr, zmm: lutInfo.zmm, preAssert: lutInfo.preAssert, vpshufbSym: vp.sym, nibSyms: vp.nibSyms, loadDeps: vp.loadDeps, nibExpr });
  }

  const loadDefSet = new Set<string>();
  for (let i = 0; i < lutEntries.length; i++) {
    const le = lutEntries[i] as (typeof lutEntries)[number];
    for (let j = 0; j < le.loadDeps.length; j++) loadDefSet.add(le.loadDeps[j] as string);
  }
  const tailDefs: string[] = [];
  for (let i = 0; i < defs.length; i++) {
    const df = defs[i] as string;
    const sp = df.startsWith("(= ") ? df.indexOf(" ", 3) : -1;
    const sym = sp > 3 ? df.slice(3, sp) : "";
    if (vpshufbSyms.has(sym) || loadDefSet.has(df)) continue;
    tailDefs.push(df);
  }
  const nonLutPre = preAsserts.filter((a) => a.indexOf("((_ repeat 4)") < 0);
  const pathHasZeroMask = path.some((p) => p.startsWith("(not (not tb_"));

  const outParts: string[][] = [];
  for (let i = 0; i < plainConjs.length; i++) {
    outParts.push([
      "(set-logic QF_ABV)",
      ...headerDecls,
      ...nonLutPre.map((a) => "(assert " + a + ")"),
      ...tailDefs.map((d) => "(assert " + d + ")"),
      ...path.map((p) => "(assert " + p + ")"),
      "(assert (not " + (plainConjs[i] as string) + "))",
      "(check-sat)",
    ]);
  }

  const lutLaneEq = (le: (typeof lutEntries)[number], k: number): string =>
    "(= ((_ extract " + String(k * 8 + 7) + " " + String(k * 8) + ") " + le.vpshufbSym + ") (select s0_mem (bvadd " + le.ptr + " ((_ zero_extend 56) " + (le.nibSyms[k] as string) + "))))";
  const nibLaneEq = (le: (typeof lutEntries)[number], k: number): string =>
    "(= " + (le.nibSyms[k] as string) + " " + substSmtSymbol(le.nibExpr, parsedEx.varName, bv64Int(k)) + ")";
  const nibLaneLt = (le: (typeof lutEntries)[number], k: number): string =>
    "(bvult " + (le.nibSyms[k] as string) + " #x10)";

  for (let i = 0; i < lutEntries.length; i++) {
    const le = lutEntries[i] as (typeof lutEntries)[number];
    const nibGoals: string[] = [];
    for (let k = 0; k < 64; k++) {
      nibGoals.push(nibLaneEq(le, k));
      nibGoals.push(nibLaneLt(le, k));
    }
    outParts.push([
      "(set-logic QF_ABV)",
      ...headerDecls,
      ...nonLutPre.map((a) => "(assert " + a + ")"),
      ...le.loadDeps.map((d) => "(assert " + d + ")"),
      "(assert (not (and " + nibGoals.join(" ") + ")))",
      "(check-sat)",
    ]);
    const vpDef = defBySym.get(le.vpshufbSym);
    if (vpDef === undefined) return null;
    for (let k = 0; k < 64; k++) {
      outParts.push([
        "(set-logic QF_ABV)",
        ...headerDecls,
        "(assert " + le.preAssert + ")",
        "(assert " + nibLaneLt(le, k) + ")",
        "(assert " + vpDef.raw + ")",
        "(assert (not " + lutLaneEq(le, k) + "))",
        "(check-sat)",
      ]);
    }
  }

  const sk = "sk_0";
  const skBody = substSmtSymbol(parsedEx.body, parsedEx.varName, sk);
  if (pathHasZeroMask) {
    outParts.push([
      "(set-logic QF_ABV)",
      ...headerDecls,
      ...nonLutPre.map((a) => "(assert " + a + ")"),
      ...tailDefs.map((d) => "(assert " + d + ")"),
      ...path.map((p) => "(assert " + p + ")"),
      "(assert (not (=> " + flagTerm + " " + substSmtSymbol(parsedEx.body, parsedEx.varName, bv64Int(0)) + ")))",
      "(check-sat)",
    ]);
    for (let k = 0; k < 64; k++) {
      const laneHyps: string[] = [];
      for (let i = 0; i < lutEntries.length; i++) {
        const le = lutEntries[i] as (typeof lutEntries)[number];
        laneHyps.push("(assert " + lutLaneEq(le, k) + ")");
        laneHyps.push("(assert " + nibLaneEq(le, k) + ")");
      }
      outParts.push([
        "(set-logic QF_ABV)",
        ...headerDecls,
        "(declare-const " + sk + " (_ BitVec 64))",
        ...nonLutPre.map((a) => "(assert " + a + ")"),
        ...tailDefs.map((d) => "(assert " + d + ")"),
        ...path.map((p) => "(assert " + p + ")"),
        ...laneHyps,
        "(assert (not (=> (= " + sk + " " + bv64Int(k) + ") (=> (not " + flagTerm + ") (not " + skBody + ")))))",
        "(check-sat)",
      ]);
    }
    outParts.push([
      "(set-logic QF_ABV)",
      ...headerDecls,
      "(declare-const " + sk + " (_ BitVec 64))",
      "(assert (not (=> (bvuge " + sk + " #x0000000000000040) (=> (not " + flagTerm + ") (not " + skBody + ")))))",
      "(check-sat)",
    ]);
  } else {
    outParts.push([
      "(set-logic QF_ABV)",
      ...headerDecls,
      "(declare-const " + sk + " (_ BitVec 64))",
      ...nonLutPre.map((a) => "(assert " + a + ")"),
      ...tailDefs.map((d) => "(assert " + d + ")"),
      ...path.map((p) => "(assert " + p + ")"),
      "(assert (not (=> (not " + flagTerm + ") (not " + skBody + "))))",
      "(check-sat)",
    ]);
    outParts.push([
      "(set-logic QF_ABV)",
      ...headerDecls,
      ...nonLutPre.map((a) => "(assert " + a + ")"),
      ...tailDefs.map((d) => "(assert " + d + ")"),
      ...path.map((p) => "(assert " + p + ")"),
      "(assert (not (=> (= " + maskSym + " #x0000000000000000) (=> " + flagTerm + " " + substSmtSymbol(parsedEx.body, parsedEx.varName, bv64Int(0)) + "))))",
      "(check-sat)",
    ]);
    for (let k = 0; k < 64; k++) {
      const laneHyps: string[] = [];
      for (let i = 0; i < lutEntries.length; i++) {
        const le = lutEntries[i] as (typeof lutEntries)[number];
        laneHyps.push("(assert " + lutLaneEq(le, k) + ")");
        laneHyps.push("(assert " + nibLaneEq(le, k) + ")");
      }
      outParts.push([
        "(set-logic QF_ABV)",
        ...headerDecls,
        ...nonLutPre.map((a) => "(assert " + a + ")"),
        ...tailDefs.map((d) => "(assert " + d + ")"),
        ...path.map((p) => "(assert " + p + ")"),
        ...laneHyps,
        "(assert (not (=> (= ((_ extract " + String(k) + " " + String(k) + ") " + maskSym + ") #b1) (=> " + flagTerm + " " + substSmtSymbol(parsedEx.body, parsedEx.varName, bv64Int(k)) + "))))",
        "(check-sat)",
      ]);
    }
  }
  return outParts;
}

function buildScalarQuantQfParts(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  preInv: string | null,
  defs: readonly string[],
  path: readonly string[],
  goal: string,
  ptrBases: readonly string[],
): string[][] | null {
  const vpmovmskbBsfParts = buildVpmovmskbBsfChainedParts(headerDecls, preAsserts, preInv, defs, path, goal);
  if (vpmovmskbBsfParts !== null) return vpmovmskbBsfParts;
  const vpshufbParts = buildVpshufbLutChainedParts(headerDecls, preAsserts, preInv, defs, path, goal);
  if (vpshufbParts !== null) return vpshufbParts;
  // Dead-path pure-BV contradiction discharge: when a negated `bvor`-tree zero-test `(not tb_or)`
  // appears alongside positive zero-tests for every leaf mask in the tree, prove `false` once in
  // vector-free `QF_BV` and chain `false` to discharge the goal without expanding wide SIMD chunks.
  const deadBvor = analyzeBvorMaskTree(defs, path);
  if (
    deadBvor !== null &&
    deadBvor.orNegated &&
    deadBvor.leaves.every((lf) => {
      const lp = deadBvor.leafPaths.get(lf);
      return lp !== undefined && !lp.negated;
    })
  ) {
    const scalarDecls = headerDecls.filter(
      (d) =>
        d.indexOf("(Array ") < 0 &&
        d.indexOf("BitVec 512") < 0 &&
        d.indexOf("BitVec 256") < 0 &&
        d.indexOf("BitVec 128") < 0 &&
        d.indexOf("zmm") < 0 &&
        d.indexOf("ymm") < 0 &&
        d.indexOf("xmm") < 0,
    );
    const leafTestDefs: string[] = [];
    const leafPathAsserts: string[] = [];
    for (let li = 0; li < deadBvor.leaves.length; li++) {
      const lp = deadBvor.leafPaths.get(deadBvor.leaves[li] as string) as BvorLeafPathInfo;
      for (let ti = 0; ti < lp.testDefRaws.length; ti++) leafTestDefs.push("(assert " + (lp.testDefRaws[ti] as string) + ")");
      leafPathAsserts.push("(assert " + lp.pathExpr + ")");
    }
    const falsePart: string[] = [
      "(set-logic QF_BV)",
      ...scalarDecls,
      ...deadBvor.treeDefRaws.map((d) => "(assert " + d + ")"),
      ...leafTestDefs,
      "(assert " + deadBvor.orPathExpr + ")",
      ...leafPathAsserts,
      "(assert (not false))",
      "(check-sat)",
    ];
    const goalHasQuant = goal.indexOf("(forall ") >= 0 || goal.indexOf("(exists ") >= 0;
    const goalPart: string[] = [
      goalHasQuant ? "(set-logic AUFBV)" : "(set-logic QF_ABV)",
      ...headerDecls,
      "(assert false)",
      "(assert (not " + goal + "))",
      "(check-sat)",
    ];
    return [falsePart, goalPart];
  }
  const hasAnyQuant =
    goal.indexOf("(forall ") >= 0 ||
    goal.indexOf("(exists ") >= 0 ||
    (preInv !== null && (preInv.indexOf("(forall ") >= 0 || preInv.indexOf("(exists ") >= 0)) ||
    preAsserts.some((a) => a.indexOf("(forall ") >= 0 || a.indexOf("(exists ") >= 0) ||
    path.some((p) => p.indexOf("(forall ") >= 0 || p.indexOf("(exists ") >= 0);
  if (!hasAnyQuant) return null;
  const conjuncts = splitTopAnds(goal);
  const allParts: string[][] = [];
  const emittedLemmas = new Set<string>();
  for (let i = 0; i < conjuncts.length; i++) {
    const cj = conjuncts[i] as string;
    if (cj.startsWith("(ite (exists ((") && cj.endsWith(")")) {
      const parsedEx = parseQuantBv64At(cj, 5);
      if (parsedEx !== null && parsedEx.kind === "exists") {
        const rest = cj.slice(parsedEx.endIdx + 1, cj.length - 1).trim();
        const tEnd = rest.startsWith("(") ? findMatchingParenSmt(rest, 0) : rest.indexOf(" ") - 1;
        if (tEnd > 0 && tEnd + 1 < rest.length) {
          const thenExpr = rest.slice(0, tEnd + 1).trim();
          const elseExpr = rest.slice(tEnd + 1).trim();
          const eEnd = elseExpr.startsWith("(") ? findMatchingParenSmt(elseExpr, 0) : elseExpr.length - 1;
          if (elseExpr.length > 0 && eEnd === elseExpr.length - 1) {
            const ew = "ew_" + String(i);
            const exHyp = substSmtSymbol(parsedEx.body, parsedEx.varName, ew);
            const thenConjuncts = splitTopAnds(thenExpr);
            let iteOk = true;
            for (let t = 0; t < thenConjuncts.length; t++) {
              const partsT = buildSingleScalarQuantQfParts(
                [...headerDecls, "(declare-const " + ew + " (_ BitVec 64))"],
                preAsserts,
                preInv,
                defs,
                [...path, exHyp],
                thenConjuncts[t] as string,
                ptrBases,
              );
              if (partsT === null) {
                iteOk = false;
                break;
              }
              for (let k = 0; k < partsT.length; k++) allParts.push(partsT[k] as string[]);
            }
            if (iteOk) {
              const negExHyp = "(forall ((" + parsedEx.varName + " (_ BitVec 64))) (not " + parsedEx.body + "))";
              const partsE = buildSingleScalarQuantQfParts(headerDecls, preAsserts, preInv, defs, [...path, negExHyp], elseExpr, ptrBases);
              if (partsE !== null) {
                for (let k = 0; k < partsE.length; k++) allParts.push(partsE[k] as string[]);
                continue;
              }
            }
            return null;
          }
        }
      }
    }
    if (cj.startsWith("(ite ") && cj.endsWith(")") && (cj.indexOf("(forall ((") >= 0 || cj.indexOf("(exists ((") >= 0)) {
      const cStart = 5;
      const cEnd = cj.charCodeAt(cStart) === 0x28 ? findMatchingParenSmt(cj, cStart) : cj.indexOf(" ", cStart) - 1;
      if (cEnd > cStart && cEnd + 2 < cj.length) {
        const condExpr = cj.slice(cStart, cEnd + 1).trim();
        if (condExpr.indexOf("(forall ") < 0 && condExpr.indexOf("(exists ") < 0) {
          const rest = cj.slice(cEnd + 1, cj.length - 1).trim();
          const tEnd = rest.startsWith("(") ? findMatchingParenSmt(rest, 0) : rest.indexOf(" ") - 1;
          if (tEnd > 0 && tEnd + 1 < rest.length) {
            const thenExpr = rest.slice(0, tEnd + 1).trim();
            const elseExpr = rest.slice(tEnd + 1).trim();
            const eEnd = elseExpr.startsWith("(") ? findMatchingParenSmt(elseExpr, 0) : elseExpr.length - 1;
            if (elseExpr.length > 0 && eEnd === elseExpr.length - 1) {
              const wrapImp = (antecedent: string, branchCj: string): string => {
                if (branchCj.startsWith("(forall ((")) {
                  const pFa = parseQuantBv64At(branchCj, 0);
                  if (pFa !== null && pFa.kind === "forall" && pFa.endIdx === branchCj.length - 1 && !new RegExp("\\b" + pFa.varName + "\\b").test(antecedent)) {
                    return "(forall ((" + pFa.varName + " (_ BitVec 64))) (=> " + antecedent + " " + pFa.body + "))";
                  }
                }
                return "(=> " + antecedent + " " + branchCj + ")";
              };
              const thenCjs = splitTopAnds(thenExpr);
              const elseCjs = splitTopAnds(elseExpr);
              const branchParts: string[][] = [];
              let iteOk = true;
              for (let t = 0; t < thenCjs.length; t++) {
                const subGoal = wrapImp(condExpr, thenCjs[t] as string);
                const partsT = buildSingleScalarQuantQfParts(headerDecls, preAsserts, preInv, defs, path, subGoal, ptrBases, emittedLemmas);
                if (partsT === null) { iteOk = false; break; }
                for (let k = 0; k < partsT.length; k++) branchParts.push(partsT[k] as string[]);
              }
              if (iteOk) {
                const notCond = "(not " + condExpr + ")";
                for (let e = 0; e < elseCjs.length; e++) {
                  const subGoal = wrapImp(notCond, elseCjs[e] as string);
                  const partsE = buildSingleScalarQuantQfParts(headerDecls, preAsserts, preInv, defs, path, subGoal, ptrBases, emittedLemmas);
                  if (partsE === null) { iteOk = false; break; }
                  for (let k = 0; k < partsE.length; k++) branchParts.push(partsE[k] as string[]);
                }
              }
              if (iteOk) {
                for (let k = 0; k < branchParts.length; k++) allParts.push(branchParts[k] as string[]);
                continue;
              }
            }
          }
        }
      }
    }
    const parts = buildSingleScalarQuantQfParts(headerDecls, preAsserts, preInv, defs, path, cj, ptrBases, emittedLemmas);
    if (parts === null) return null;
    for (let k = 0; k < parts.length; k++) allParts.push(parts[k] as string[]);
  }
  return allParts.length > 0 ? allParts : null;
}

/**
 * Computes strongly connected components of the cutpoint transition graph using an
 * iterative Tarjan's algorithm (explicit call-frame stack, never overflows host stack).
 * An edge `(u -> v)` lies on a cycle iff `u === v` or `sccOf(u) === sccOf(v)`.
 */
export function computeCutpointSccs(nodes: readonly number[], adj: Map<number, Set<number>>): Map<number, number> {
  const index = new Map<number, number>();
  const lowlink = new Map<number, number>();
  const onStack = new Set<number>();
  const tarjanStack: number[] = [];
  const sccOf = new Map<number, number>();
  let nextIdx = 0;
  let nextScc = 0;

  type Frame = { v: number; neighbors: number[]; idx: number };
  const frames: Frame[] = [];

  for (let i = 0; i < nodes.length; i++) {
    const start = nodes[i] as number;
    if (index.has(start)) continue;

    index.set(start, nextIdx);
    lowlink.set(start, nextIdx);
    nextIdx += 1;
    tarjanStack.push(start);
    onStack.add(start);
    const startSet = adj.get(start);
    const startNbrs: number[] = [];
    if (startSet !== undefined) {
      for (const n of startSet) startNbrs.push(n);
    }
    frames.push({ v: start, neighbors: startNbrs, idx: 0 });

    while (frames.length > 0) {
      const top = frames[frames.length - 1] as Frame;
      if (top.idx < top.neighbors.length) {
        const w = top.neighbors[top.idx] as number;
        top.idx += 1;
        if (!index.has(w)) {
          index.set(w, nextIdx);
          lowlink.set(w, nextIdx);
          nextIdx += 1;
          tarjanStack.push(w);
          onStack.add(w);
          const wSet = adj.get(w);
          const wNbrs: number[] = [];
          if (wSet !== undefined) {
            for (const n of wSet) wNbrs.push(n);
          }
          frames.push({ v: w, neighbors: wNbrs, idx: 0 });
        } else if (onStack.has(w)) {
          const lv = lowlink.get(top.v) as number;
          const iw = index.get(w) as number;
          if (iw < lv) lowlink.set(top.v, iw);
        }
      } else {
        frames.pop();
        const v = top.v;
        const lv = lowlink.get(v) as number;
        if ((index.get(v) as number) === lv) {
          const id = nextScc;
          nextScc += 1;
          while (tarjanStack.length > 0) {
            const w = tarjanStack.pop() as number;
            onStack.delete(w);
            sccOf.set(w, id);
            if (w === v) break;
          }
        }
        if (frames.length > 0) {
          const parent = frames[frames.length - 1] as Frame;
          const lp = lowlink.get(parent.v) as number;
          if (lv < lp) lowlink.set(parent.v, lv);
        }
      }
    }
  }
  return sccOf;
}

function byteSpanRefToU64Expr(ref: SpecByteSpanRef, params: readonly SpecParam[]): SpecExpr {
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

/**
 * Decode reachable x86-64 instructions starting at offset 0.
 * Fast path: linear `decodeLeaf(bytes)`. If linear decoding fails on unreachable zero/NOP
 * alignment padding after an unconditional `jmp`/`ret`, falls back to CFG-reachable decoding
 * through the same `decodeLeaf` decoder, failing closed if any skipped byte is not `0x00`/`0x90`
 * or if any reachable instruction fails to decode.
 */
export function decodeReachableX64(
  bytes: readonly number[],
): { ok: true; insns: DecodedInsn[] } | { ok: false; offset: number; message: string } {
  const linear = decodeLeaf(bytes);
  if (linear.ok) return { ok: true, insns: linear.insns };
  const byOff = new Map<number, DecodedInsn>();
  const work: number[] = [0];
  const visited = new Set<number>();
  const covered = new Uint8Array(bytes.length);
  while (work.length > 0) {
    let cur = work.pop() as number;
    while (cur >= 0 && cur < bytes.length && !visited.has(cur)) {
      visited.add(cur);
      let found: DecodedInsn | null = null;
      const maxLen = Math.min(15, bytes.length - cur);
      for (let len = 1; len <= maxLen; len++) {
        const sub = decodeLeaf(bytes.slice(cur, cur + len));
        if (sub.ok && sub.insns.length === 1) {
          const di = sub.insns[0] as DecodedInsn;
          found = {
            ...di,
            offset: cur,
            branchTarget: di.branchTarget !== null ? cur + di.branchTarget : null,
          };
          break;
        }
      }
      if (found === null) {
        return { ok: false, offset: cur, message: linear.message };
      }
      byOff.set(cur, found);
      for (let b = 0; b < found.length; b++) covered[cur + b] = 1;
      const op = found.opName;
      if (found.branchTarget !== null && found.branchTarget >= 0 && found.branchTarget < bytes.length && !visited.has(found.branchTarget)) {
        work.push(found.branchTarget);
      }
      if (op === "ret" || op === "jmp") break;
      cur += found.length;
    }
  }
  for (let i = 0; i < bytes.length; i++) {
    if (covered[i] === 0 && bytes[i] !== 0x00 && bytes[i] !== 0x90) {
      return { ok: false, offset: linear.offset, message: linear.message };
    }
  }
  const insns = Array.from(byOff.values()).sort((a, b) => a.offset - b.offset);
  return insns.length > 0 ? { ok: true, insns } : { ok: false, offset: linear.offset, message: linear.message };
}

function readStackU64(mem: string, rspBase: string, disp: number): string {
  const bytes8: string[] = [];
  for (let b = 7; b >= 0; b--) {
    const off = disp + b;
    const addr = off === 0 ? rspBase : "(bvadd " + rspBase + " " + bv64Int(off) + ")";
    bytes8.push("(select " + mem + " " + addr + ")");
  }
  return "(concat " + bytes8.join(" ") + ")";
}

export type ProveCallerStackWindow = {
  forbiddenPrefixBytes: number;
  windowBytes: number;
  writable: boolean;
};

/**
 * Rejects any read-only constant region that overlaps the routine's own instruction bytes
 * `[codeVa, codeVa + codeBytes.length)` or conflicts with another overlapping read-only region.
 * Without this check, untrusted standalone `--rodata-hex` bytes placed over `[codeVa, ...)` would
 * become contradictory solver assumptions when a routine reads from its own code range.
 */
export function validateRoRegionsAgainstCode(
  codeVa: number,
  codeBytes: readonly number[],
  roRegions: readonly { va: number; bytes: readonly number[] | Uint8Array }[],
): { ok: true } | { ok: false; code: string; message: string } {
  const codeLo = codeVa;
  const codeHi = codeVa + codeBytes.length;
  if (!Number.isSafeInteger(codeLo) || codeLo < 0 || !Number.isSafeInteger(codeHi)) {
    return { ok: false, code: "prove-rodata-code-overlap", message: "invalid code VA range for rodata validation" };
  }
  for (let i = 0; i < roRegions.length; i++) {
    const reg = roRegions[i]!;
    const regLo = reg.va;
    const regHi = reg.va + reg.bytes.length;
    if (!Number.isSafeInteger(regLo) || regLo < 0 || !Number.isSafeInteger(regHi)) {
      return { ok: false, code: "prove-rodata-code-overlap", message: `rodata region ${String(i)} has invalid VA range` };
    }
    if (reg.bytes.length > 0 && codeBytes.length > 0 && regLo < codeHi && codeLo < regHi) {
      return {
        ok: false,
        code: "prove-rodata-code-overlap",
        message: `rodata region [0x${regLo.toString(16)}, 0x${regHi.toString(16)}) overlaps routine code [0x${codeLo.toString(16)}, 0x${codeHi.toString(16)})`,
      };
    }
    for (let j = 0; j < i; j++) {
      const prev = roRegions[j]!;
      const prevLo = prev.va;
      const prevHi = prev.va + prev.bytes.length;
      if (reg.bytes.length > 0 && prev.bytes.length > 0 && regLo < prevHi && prevLo < regHi) {
        const ovLo = Math.max(regLo, prevLo);
        const ovHi = Math.min(regHi, prevHi);
        for (let va = ovLo; va < ovHi; va++) {
          if ((reg.bytes[va - regLo] as number) !== (prev.bytes[va - prevLo] as number)) {
            return {
              ok: false,
              code: "prove-rodata-conflict",
              message: `overlapping rodata regions disagree at VA 0x${va.toString(16)}`,
            };
          }
        }
      }
    }
  }
  return { ok: true };
}

export function emitX64ProofVcs(
  bytes: readonly number[],
  spec: RoutineSpec,
  hints: ProofHints | null,
  eraseOnly: boolean = false,
  smtOnly: boolean = false,
  fragmentExits: readonly number[] = [],
  callerStackWindow: ProveCallerStackWindow | null = null,
  jumpTableCtx: JumpTableContext | null = null,
  fpModel: "refuse" | "opaque-bv" | "ieee" = "refuse",
): VcEmitResult {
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

  const decoded = decodeReachableX64(bytes);
  if (!decoded.ok) {
    return { ok: false, code: "prove-decode-failed", message: decoded.message };
  }
  for (let i = 0; i < decoded.insns.length; i++) {
    const ins = decoded.insns[i] as DecodedInsn;
    if (ins.segPrefix !== undefined) {
      return {
        ok: false,
        code: "prove-unmodeled-insn",
        message: `segment-prefixed instruction (${ins.segPrefix}: ${ins.opName}) at offset 0x${ins.offset.toString(16)} is not modeled in the flat memory prover`,
      };
    }
  }
  let smtJtCtx: X64SmtJumpTableCtx | null = null;
  const roTables: { va: number; entrySize: number; bytes: readonly number[] }[] = [];
  if (jumpTableCtx !== null) {
    const roCheck = validateRoRegionsAgainstCode(jumpTableCtx.codeVa, bytes, jumpTableCtx.roRegions);
    if (!roCheck.ok) {
      return { ok: false, code: roCheck.code, message: roCheck.message };
    }
    const indexOf = new Map<number, number>();
    for (let i = 0; i < decoded.insns.length; i++) {
      indexOf.set((decoded.insns[i] as DecodedInsn).offset, i);
    }
    const discovered = discoverJumpTables(decoded.insns, indexOf, bytes.length, jumpTableCtx, X86_64_ARCH);
    if (discovered.ok === false) {
      return {
        ok: false,
        code: "prove-unmodeled-insn",
        message: discovered.violation.message,
      };
    }
    if (discovered.tables.length > MAX_X64_JT_SITES) {
      return {
        ok: false,
        code: "prove-term-budget",
        message: `routine has ${String(discovered.tables.length)} jump-table dispatch sites, exceeding SMT limit of ${String(MAX_X64_JT_SITES)}`,
      };
    }
    const tablesByJmpOffset = new Map<number, CertifiedJumpTable>();
    const seenTableSpans = new Set<string>();
    let totalPinnedBytes = 0;
    for (let t = 0; t < discovered.tables.length; t++) {
      const tbl = discovered.tables[t] as CertifiedJumpTable;
      const jmpInsn = decoded.insns[tbl.jmpIndex] as DecodedInsn;
      tablesByJmpOffset.set(jmpInsn.offset, tbl);
      const byteLen = tbl.entryCount * tbl.entrySize;
      const spanKey = String(tbl.tableVa) + ":" + String(byteLen);
      if (seenTableSpans.has(spanKey)) continue;
      if (totalPinnedBytes + byteLen > MAX_X64_JT_PINNED_BYTES) {
        return {
          ok: false,
          code: "prove-term-budget",
          message: `aggregate jump-table bytes (${String(totalPinnedBytes + byteLen)}) exceed SMT pinning budget of ${String(MAX_X64_JT_PINNED_BYTES)} bytes`,
        };
      }
      seenTableSpans.add(spanKey);
      totalPinnedBytes += byteLen;
      for (let r = 0; r < jumpTableCtx.roRegions.length; r++) {
        const reg = jumpTableCtx.roRegions[r]!;
        if (tbl.tableVa >= reg.va && tbl.tableVa + byteLen <= reg.va + reg.bytes.length) {
          const start = tbl.tableVa - reg.va;
          const slice: number[] = [];
          for (let b = 0; b < byteLen; b++) slice.push(reg.bytes[start + b] as number);
          roTables.push({ va: tbl.tableVa, entrySize: tbl.entrySize, bytes: slice });
          break;
        }
      }
    }
    // Also expose standalone read-only constant regions (e.g. RIP-relative rodata loads without jump tables),
    // pinning concrete bytes up to the deterministic `MAX_X64_JT_PINNED_BYTES` budget.
    for (let r = 0; r < jumpTableCtx.roRegions.length; r++) {
      const reg = jumpTableCtx.roRegions[r]!;
      if (reg.bytes.length === 0) continue;
      const spanKey = String(reg.va) + ":" + String(reg.bytes.length);
      if (seenTableSpans.has(spanKey)) continue;
      if (totalPinnedBytes + reg.bytes.length <= MAX_X64_JT_PINNED_BYTES) {
        seenTableSpans.add(spanKey);
        totalPinnedBytes += reg.bytes.length;
        const slice: number[] = [];
        for (let b = 0; b < reg.bytes.length; b++) slice.push(reg.bytes[b] as number);
        roTables.push({ va: reg.va, entrySize: 1, bytes: slice });
      }
    }
    smtJtCtx = { codeVa: jumpTableCtx.codeVa, isPie: jumpTableCtx.isPie === true, tablesByJmpOffset };
  }
  const reqAlignByOffset = new Map<number, number>();
  for (let i = 0; i < decoded.insns.length; i++) {
    const di = decoded.insns[i] as (typeof decoded.insns)[number];
    if (di.addr32 === true) {
      return {
        ok: false,
        code: "prove-unmodeled-insn",
        message: `${di.opName} with a 32-bit address-size override at 0x${di.offset.toString(16)} is not supported`,
      };
    }
    let maxReq = 1;
    for (let m = 0; m < di.memAccess.length; m++) {
      const ra = (di.memAccess[m] as { requiredAlign: number }).requiredAlign;
      if (ra > maxReq) maxReq = ra;
    }
    if (maxReq > 1) reqAlignByOffset.set(di.offset, maxReq);
  }
  const liftedRes = liftAndCheckX64(decoded.insns);
  if (!liftedRes.ok) {
    return {
      ok: false,
      code: "prove-ir-lifter-mismatch",
      message: `x64 IR lifter disagreed with decoder at 0x${liftedRes.offset.toString(16)} (${liftedRes.opName}): ${liftedRes.mismatches.join("; ")}`,
    };
  }
  const decodedByOffset = new Map<number, DecodedInsn>();
  for (let i = 0; i < decoded.insns.length; i++) {
    const di = decoded.insns[i] as DecodedInsn;
    decodedByOffset.set(di.offset, di);
  }
  const allowX64Fp =
    fpModel === "ieee" ||
    (spec.fpEnv !== undefined && spec.fpEnv !== null) ||
    spec.params.some((p) => p.kind === "float") ||
    spec.returns.some((r) => r.sort === "f32" || r.sort === "f64" || r.sort === "vec4f" || r.sort === "vec2d" || r.sort === "v128") ||
    spec.folds.some((f) => f.elem === "f32le" || f.elem === "f64le");
  const fpDecodedByOffset = allowX64Fp ? decodedByOffset : null;
  const insnMap = new Map<number, LiftedInsn>();
  let rspWritten = false;
  let memWritten = false;
  let usesVector = allowX64Fp;
  let needsYmm256 = false;
  let needsZmm512 = false;
  let usesKmask = false;
  for (let i = 0; i < liftedRes.lifted.length; i++) {
    const ins = liftedRes.lifted[i] as LiftedInsn;
    insnMap.set(ins.offset, ins);
    if (allowX64Fp && isX64FpMnemonic(ins.opName)) {
      usesVector = true;
      const di = decodedByOffset.get(ins.offset);
      if (di !== undefined) {
        if (di.memAccess.some((m) => m.kind === "write")) memWritten = true;
        if (di.opWidth === 256 || di.srcWidth === 256) needsYmm256 = true;
        if (di.opWidth === 512 || di.srcWidth === 512) needsZmm512 = true;
        if (di.evexMask !== undefined && di.evexMask >= 1) usesKmask = true;
        for (let r = 0; r < di.readsRegs.length; r++) {
          const rn = di.readsRegs[r] as string;
          if (rn.startsWith("ymm")) needsYmm256 = true;
          if (rn.startsWith("zmm") || vecRegIdxNum(rn) >= 16) needsZmm512 = true;
        }
        for (let r = 0; r < di.writesRegs.length; r++) {
          const rn = di.writesRegs[r] as string;
          if (rn.startsWith("ymm")) needsYmm256 = true;
          if (rn.startsWith("zmm") || vecRegIdxNum(rn) >= 16) needsZmm512 = true;
        }
      }
    }
    if (ins.opName !== "ret") {
      if (ins.opName === "push" || ins.opName === "pop" || ins.opName === "call" || ins.opName === "leave") {
        rspWritten = true;
      }
      for (let s = 0; s < ins.stmts.length; s++) {
        const st = ins.stmts[s] as IrStmt;
        if (st.kind === "writeReg" && st.place.reg === "rsp") rspWritten = true;
        if (st.kind === "havocReg" && st.place.reg === "rsp") rspWritten = true;
        if (st.kind === "push" || st.kind === "pop" || st.kind === "call") rspWritten = true;
        if (st.kind === "store" || st.kind === "storeVec" || st.kind === "storeMask" || st.kind === "havocMem" || st.kind === "push" || st.kind === "call") memWritten = true;
        if (st.kind === "setFlags" && st.spec.kind === "vptest") {
          usesVector = true;
          if (st.spec.width === 256) needsYmm256 = true;
          if (st.spec.width === 512) needsZmm512 = true;
        }
        if (st.kind === "writeVec" || st.kind === "storeVec" || st.kind === "vzeroUpper") {
          usesVector = true;
          if (st.kind === "writeVec") {
            if (st.width === 256) needsYmm256 = true;
            if (st.width === 512 || vecRegIdxNum(st.reg) >= 16) needsZmm512 = true;
            if (st.maskReg !== undefined && st.maskReg >= 1) usesKmask = true;
          }
          if (st.kind === "storeVec") {
            if (st.bytes === 32) needsYmm256 = true;
            if (st.bytes === 64) needsZmm512 = true;
            if (st.maskReg !== undefined && st.maskReg >= 1) usesKmask = true;
          }
          if (st.kind === "vzeroUpper") needsYmm256 = true;
          if (st.kind !== "vzeroUpper" && vecExprNeedsYmm256(st.value)) needsYmm256 = true;
          if (st.kind !== "vzeroUpper" && vecExprNeedsZmm512(st.value)) needsZmm512 = true;
        }
        if (st.kind === "writeMask" || st.kind === "storeMask") {
          usesKmask = true;
          if (st.kind === "writeMask" && (st.value.kind === "maskFromVecCmp" || st.value.kind === "maskFromVecMsb")) {
            usesVector = true;
            if (st.value.width === 256) needsYmm256 = true;
            if (st.value.width === 512) needsZmm512 = true;
            if (vecExprNeedsZmm512(st.value.a)) needsZmm512 = true;
            if (st.value.kind === "maskFromVecCmp" && vecExprNeedsZmm512(st.value.b)) needsZmm512 = true;
          }
        }
        if (st.kind === "setFlags" && st.spec.kind === "kortest") {
          usesKmask = true;
        }
        if (st.kind === "writeReg") {
          if (st.value.kind === "vecToGpr" || st.value.kind === "vecMovemask") {
            usesVector = true;
            if (st.value.kind === "vecMovemask" && st.value.width === 256) needsYmm256 = true;
          } else if (st.value.kind === "maskToGpr") {
            usesKmask = true;
          }
        }
      }
    }
  }
  function hintUsesVec(expr: SpecExpr): { vec: boolean; ymm: boolean; zmm: boolean } {
    if (expr.op === "vec_broadcast_eq" || expr.op === "vec_eq" || expr.op === "vec_lane" || expr.op === "vec_lane_sum") {
      const zmm = expr.reg.startsWith("zmm");
      return { vec: true, ymm: zmm || expr.reg.startsWith("ymm"), zmm };
    }
    if (expr.op === "bin" || expr.op === "cmp") {
      const a = hintUsesVec(expr.a);
      const b = hintUsesVec(expr.b);
      return { vec: a.vec || b.vec, ymm: a.ymm || b.ymm, zmm: a.zmm || b.zmm };
    }
    if (expr.op === "bitnot" || expr.op === "zext" || expr.op === "sext" || expr.op === "trunc" || expr.op === "not") {
      return hintUsesVec(expr.x);
    }
    if (expr.op === "and" || expr.op === "or") {
      let vec = false;
      let ymm = false;
      let zmm = false;
      for (let k = 0; k < expr.args.length; k++) {
        const sub = hintUsesVec(expr.args[k] as SpecExpr);
        if (sub.vec) vec = true;
        if (sub.ymm) ymm = true;
        if (sub.zmm) zmm = true;
      }
      return { vec, ymm, zmm };
    }
    if (expr.op === "ite") {
      const c = hintUsesVec(expr.cond);
      const t = hintUsesVec(expr.thenExpr);
      const e = hintUsesVec(expr.elseExpr);
      return { vec: c.vec || t.vec || e.vec, ymm: c.ymm || t.ymm || e.ymm, zmm: c.zmm || t.zmm || e.zmm };
    }
    if (expr.op === "quant") {
      const lo = hintUsesVec(expr.lo);
      const hi = hintUsesVec(expr.hi);
      const body = hintUsesVec(expr.body);
      return { vec: lo.vec || hi.vec || body.vec, ymm: lo.ymm || hi.ymm || body.ymm, zmm: lo.zmm || hi.zmm || body.zmm };
    }
    return { vec: false, ymm: false, zmm: false };
  }
  if (hints !== null) {
    for (let h = 0; h < hints.invariants.length; h++) {
      const inv = hints.invariants[h] as HintInvariant;
      const e = hintUsesVec(inv.expr);
      if (e.vec) usesVector = true;
      if (e.ymm) needsYmm256 = true;
      if (e.zmm) needsZmm512 = true;
      if (inv.ranking !== null) {
        const r = hintUsesVec(inv.ranking);
        if (r.vec) usesVector = true;
        if (r.ymm) needsYmm256 = true;
        if (r.zmm) needsZmm512 = true;
      }
    }
    if (hints.retExprs !== undefined) {
      for (let h = 0; h < hints.retExprs.length; h++) {
        const re = hintUsesVec((hints.retExprs[h] as NonNullable<ProofHints["retExprs"]>[number]).expr);
        if (re.vec) usesVector = true;
        if (re.ymm) needsYmm256 = true;
        if (re.zmm) needsZmm512 = true;
      }
    }
  }
  const vecBits: 0 | 128 | 256 | 512 = !usesVector ? 0 : needsZmm512 ? 512 : needsYmm256 ? 256 : 128;
  for (let i = 0; i < decoded.insns.length; i++) {
    const di = decoded.insns[i] as (typeof decoded.insns)[number];
    if (di.opName === "ret") continue;
    for (let w = 0; w < di.writesRegs.length; w++) {
      const wr = di.writesRegs[w] as string;
      if (wr === "rsp" || wr === "esp" || wr === "sp" || wr === "spl") rspWritten = true;
    }
    for (let m = 0; m < di.memAccess.length; m++) {
      const mk = (di.memAccess[m] as (typeof di.memAccess)[number]).kind;
      if (mk === "write" || mk === "readwrite") memWritten = true;
    }
  }
  if (!insnMap.has(0)) {
    return { ok: false, code: "prove-decode-failed", message: "no instruction at offset 0" };
  }

  const invByOffset = new Map<number, HintInvariant>();
  const stopOffsets = new Set<number>();
  if (hints !== null) {
    if (hints.invariants.length > MAX_CUTPOINTS) {
      return {
        ok: false,
        code: "prove-cutpoint-limit",
        message: `cutpoint count (${String(hints.invariants.length)}) exceeds cap of ${String(MAX_CUTPOINTS)}`,
      };
    }
    for (let i = 0; i < hints.invariants.length; i++) {
      const inv = hints.invariants[i] as HintInvariant;
      if (!insnMap.has(inv.offset)) {
        return { ok: false, code: "hints-invalid", message: `invariant offset 0x${inv.offset.toString(16)} is not an instruction boundary` };
      }
      if (invByOffset.has(inv.offset)) {
        return { ok: false, code: "hints-invalid", message: `duplicate invariant offset 0x${inv.offset.toString(16)}` };
      }
      invByOffset.set(inv.offset, inv);
      stopOffsets.add(inv.offset);
    }
  }

  const fragmentExitSet = new Set<number>();
  if (fragmentExits.length > 0) {
    if (spec.contractId !== null) {
      return {
        ok: false,
        code: "prove-invalid-exit-offset",
        message: "contract-backed routines may not use fragment_exits and must return via ret",
      };
    }
    const reachableExternalTargets = new Set<number>();
    for (let i = 0; i < decoded.insns.length; i++) {
      const di = decoded.insns[i] as (typeof decoded.insns)[number];
      if (di.branchTarget !== null && (di.branchTarget < 0 || di.branchTarget >= bytes.length)) {
        reachableExternalTargets.add(di.branchTarget);
      }
      if (di.offset + di.length === bytes.length && di.opName !== "ret" && di.opName !== "jmp") {
        reachableExternalTargets.add(bytes.length);
      }
    }
    for (let i = 0; i < fragmentExits.length; i++) {
      const off = fragmentExits[i] as number;
      if (off >= 0 && off < bytes.length) {
        return {
          ok: false,
          code: "prove-invalid-exit-offset",
          message: `fragment exit offset 0x${off.toString(16)} is inside routine slice [0, 0x${bytes.length.toString(16)})`,
        };
      }
      if (!reachableExternalTargets.has(off)) {
        return {
          ok: false,
          code: "prove-invalid-exit-offset",
          message: `fragment exit offset ${String(off)} is not a reachable external target of this slice`,
        };
      }
      fragmentExitSet.add(off);
    }
  }

  const bindings = buildBindings(spec, hints);
  if (!bindings.ok) return bindings;
  const { paramBindings, paramDelta, retBindings, retDelta, retExprs } = bindings;
  let effVecBits: 0 | 128 | 256 | 512 = vecBits;
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const regName = paramBindings.get(p.name);
    if (regName === undefined) continue;
    const extLoc: ExtendedParamLoc | null = parseExtendedParamLoc(regName);
    if (extLoc !== null && !isStackParamLoc(extLoc)) {
      if (extLoc.minBits > effVecBits) effVecBits = extLoc.minBits;
    }
  }
  if (hints !== null && hints.calleeSummaries !== undefined) {
    for (let i = 0; i < hints.calleeSummaries.length; i++) {
      const cs = hints.calleeSummaries[i] as CalleeSummaryHint;
      if (cs.hoare !== undefined) {
        const hs = cs.hoare.spec;
        if (
          hs.params.some((p) => p.kind === "float") ||
          hs.returns.some((r) => r.sort === "f32" || r.sort === "f64" || r.sort === "vec4f")
        ) {
          if (effVecBits < 128) effVecBits = 128;
        }
      }
      for (let j = 0; j < cs.clobbers.length; j++) {
        const cl = cs.clobbers[j] as string;
        if (cl.startsWith("zmm")) effVecBits = 512;
        else if (cl.startsWith("ymm") && effVecBits < 256) effVecBits = 256;
        else if (cl.startsWith("xmm") && effVecBits < 128) effVecBits = 128;
        else if (/^k[0-7]$/.test(cl)) usesKmask = true;
      }
    }
  }
  const nextSym = { n: 0 };
  const termBudgetLimit = effVecBits > 0 ? MAX_TERM_CHARS_VEC : MAX_TERM_CHARS;
  const execTermBudgetLimit = effVecBits > 0 ? MAX_TERM_CHARS_VEC : MAX_EXEC_TERM_CHARS;
  const termBudget = { remaining: termBudgetLimit };
  const execTermBudget = { remaining: execTermBudgetLimit };
  const entry = freshState("s0", 0, nextSym, execTermBudget, effVecBits, usesKmask);
  const foldFnNames = new Map<string, string>();
  const baseHeader: string[] = [
    "(set-option :produce-models false)",
    ...entry.decls,
  ];
  const preAsserts: string[] = [];
  const extStackReadRegions: { lo: string; hi: string }[] = [];
  const paramTerms = new Map<string, string>();
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const regName = paramBindings.get(p.name);
    if (regName === undefined) return { ok: false, code: "prove-binding-error", message: `no register binding for '${p.name}'` };
    const extLoc: ExtendedParamLoc | null = parseExtendedParamLoc(regName);
    let pTerm: string | null = null;
    if (extLoc !== null) {
      if (extLoc.kind === "vec_lane0") {
        const vSym = entry.st.vecs?.get("xmm" + String(extLoc.vecIdx)) ?? null;
        if (vSym === null) return { ok: false, code: "prove-binding-error", message: `vector location '${regName}' unavailable` };
        pTerm = "((_ extract 7 0) " + vSym + ")";
      } else if (extLoc.kind === "vec_splat8") {
        const vSym = entry.st.vecs?.get("xmm" + String(extLoc.vecIdx)) ?? null;
        if (vSym === null) return { ok: false, code: "prove-binding-error", message: `vector location '${regName}' unavailable` };
        const byteTerm = "((_ extract 7 0) " + vSym + ")";
        const declaredBits = extLoc.minBits;
        const repCount = declaredBits / 8;
        const targetSlice =
          declaredBits === effVecBits
            ? vSym
            : "((_ extract " + String(declaredBits - 1) + " 0) " + vSym + ")";
        preAsserts.push("(= " + targetSlice + " ((_ repeat " + String(repCount) + ") " + byteTerm + "))");
        pTerm = byteTerm;
      } else if (extLoc.kind === "vec_lut16") {
        const vSym = entry.st.vecs?.get("xmm" + String(extLoc.vecIdx)) ?? null;
        if (vSym === null) return { ok: false, code: "prove-binding-error", message: `vector location '${regName}' unavailable` };
        const ptrSym = "p_lut_" + String(i);
        baseHeader.push("(declare-const " + ptrSym + " (_ BitVec 64))");
        const bytes16: string[] = [];
        for (let b = 15; b >= 0; b--) {
          const addr = b === 0 ? ptrSym : "(bvadd " + ptrSym + " " + bv64Int(b) + ")";
          bytes16.push("(select s0_mem " + addr + ")");
        }
        const lut128 = "(concat " + bytes16.join(" ") + ")";
        const rep128 = effVecBits / 128;
        const fullLut = rep128 === 1 ? lut128 : "((_ repeat " + String(rep128) + ") " + lut128 + ")";
        preAsserts.push("(= " + vSym + " " + fullLut + ")");
        pTerm = ptrSym;
      } else if (isStackParamLoc(extLoc)) {
        const sw = extendedStackLocWidth(extLoc) as 1 | 4 | 8;
        const addr = extLoc.disp === 0 ? "s0_rsp" : "(bvadd s0_rsp " + bv64Int(extLoc.disp) + ")";
        const addrHi = "(bvadd s0_rsp " + bv64Int(extLoc.disp + sw) + ")";
        extStackReadRegions.push({ lo: addr, hi: addrHi });
        pTerm = sw === 1 ? "(select s0_mem " + addr + ")" : loadMemBytesLe("s0_mem", addr, sw);
      }
    } else {
      const raw = readReg(entry.st, regName);
      if (raw !== null) {
        const minus = paramDelta.get(p.name);
        if (minus === undefined) {
          pTerm = raw;
        } else {
          const m = readReg(entry.st, minus);
          pTerm = m === null ? null : "(bvsub " + raw + " " + m + ")";
        }
      }
    }
    if (pTerm === null) return { ok: false, code: "prove-binding-error", message: `invalid register '${regName}'` };
    paramTerms.set(p.name, pTerm);
  }

  /** A parameter's entry value: its bound register, minus the `minus_reg` delta, or extended vector/stack location. */
  const paramTerm = (name: string): string | null => paramTerms.get(name) ?? null;

  const readSpan64 = (spanParamName: string): string | null => {
    const spReg = paramBindings.get(spanParamName);
    if (spReg === undefined) return null;
    const computed = paramTerm(spanParamName);
    if (computed === null) return null;
    if (paramDelta.has(spanParamName)) return computed;
    const raw = computed;
    const spObj = findParam(spec, spanParamName);
    if (spObj !== null && spObj.kind === "int") {
      if (spObj.sort === "u32") return "((_ zero_extend 32) " + raw + ")";
      if (spObj.sort === "u16") return "((_ zero_extend 48) " + raw + ")";
      if (spObj.sort === "u8") return "((_ zero_extend 56) " + raw + ")";
    }
    return raw;
  };
  const lowerSpanExpr64 = (span: SpecSpanExpr): { term: string; noOverflow: string[] } | null => {
    if (span.op === "const") {
      if (!Number.isSafeInteger(span.value) || span.value < 0) return null;
      return { term: bv64Int(span.value), noOverflow: [] };
    }
    if (span.op === "param") {
      const t = readSpan64(span.name);
      if (t === null) return null;
      return { term: t, noOverflow: [] };
    }
    const a = lowerSpanExpr64(span.a);
    const b = lowerSpanExpr64(span.b);
    if (a === null || b === null) return null;
    const noOverflow = [...a.noOverflow, ...b.noOverflow];
    if (span.op === "add") {
      const term = "(bvadd " + a.term + " " + b.term + ")";
      noOverflow.push("(bvuge " + term + " " + a.term + ")");
      return { term, noOverflow };
    }
    if (span.op === "sub") {
      const term = "(bvsub " + a.term + " " + b.term + ")";
      noOverflow.push("(bvuge " + a.term + " " + b.term + ")");
      return { term, noOverflow };
    }
    const term = "(bvmul " + a.term + " " + b.term + ")";
    noOverflow.push("(= ((_ extract 127 64) (bvmul ((_ zero_extend 64) " + a.term + ") ((_ zero_extend 64) " + b.term + "))) #x0000000000000000)");
    return { term, noOverflow };
  };
  const ptrBases: string[] = [];
  const ptrSpanTerms = new Map<string, { base: string; span: string }>();

  // Contract bounds + pointer non-wrap + disjoint_pairs
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const regName = paramBindings.get(p.name);
    if (regName === undefined) return { ok: false, code: "prove-binding-error", message: `no register binding for '${p.name}'` };
    const pTerm = paramTerm(p.name);
    if (pTerm === null) return { ok: false, code: "prove-binding-error", message: `invalid register '${regName}'` };
    if (p.kind === "int") {
      if (p.min !== null) preAsserts.push("(bvuge " + pTerm + " " + u65ToSmt(p.min, p.sort) + ")");
      if (p.max !== null) preAsserts.push("(bvule " + pTerm + " " + u65ToSmt(p.max, p.sort) + ")");
    } else if (p.kind === "float") {
      if (p.finiteOnly === true) {
        if (p.sort === "vec4f") {
          for (let lane = 0; lane < 4; lane++) {
            const fp = "((_ to_fp 8 24) ((_ extract " + String(lane * 32 + 31) + " " + String(lane * 32) + ") " + pTerm + "))";
            preAsserts.push("(and (not (fp.isNaN " + fp + ")) (not (fp.isInfinite " + fp + ")))");
          }
        } else if (p.sort === "vec2d") {
          for (let lane = 0; lane < 2; lane++) {
            const fp = "((_ to_fp 11 53) ((_ extract " + String(lane * 64 + 63) + " " + String(lane * 64) + ") " + pTerm + "))";
            preAsserts.push("(and (not (fp.isNaN " + fp + ")) (not (fp.isInfinite " + fp + ")))");
          }
        } else if (p.sort === "f32" || p.sort === "f64") {
          const eb = p.sort === "f32" ? "8 24" : "11 53";
          const fp = "((_ to_fp " + eb + ") " + pTerm + ")";
          preAsserts.push("(and (not (fp.isNaN " + fp + ")) (not (fp.isInfinite " + fp + ")))");
        }
      }
    } else if (p.kind === "ptr") {
      ptrBases.push(pTerm);
      if (!p.nullable) preAsserts.push("(not (= " + pTerm + " " + bv64Int(0) + "))");
      let spTerm: string | null = null;
      if (p.spanExpr !== null) {
        const spRes = lowerSpanExpr64(p.spanExpr);
        if (spRes !== null) {
          for (let k = 0; k < spRes.noOverflow.length; k++) preAsserts.push(spRes.noOverflow[k] as string);
          spTerm = spRes.term;
        }
      } else if (p.spanParam !== null) {
        spTerm = readSpan64(p.spanParam);
      } else if (p.fixedSpan !== null) {
        spTerm = bv64Int(p.fixedSpan);
      }
      if (spTerm !== null) {
        preAsserts.push("(bvuge (bvadd " + pTerm + " " + spTerm + ") " + pTerm + ")");
        ptrSpanTerms.set(p.name, { base: pTerm, span: spTerm });
      }
    }
  }
  for (let i = 0; i < spec.disjointPairs.length; i++) {
    const pair = spec.disjointPairs[i] as [string, string];
    const a = ptrSpanTerms.get(pair[0]);
    const b = ptrSpanTerms.get(pair[1]);
    if (a !== undefined && b !== undefined) {
      preAsserts.push(
        "(or (= " + a.span + " " + bv64Int(0) + ") (= " + b.span + " " + bv64Int(0) + ")" +
        " (bvule (bvadd " + a.base + " " + a.span + ") " + b.base + ")" +
        " (bvule (bvadd " + b.base + " " + b.span + ") " + a.base + "))",
      );
    }
  }
  const privBytes = spec.stackBytes + spec.redZoneBytes;
  const hasPtrParam = spec.params.some((p) => p.kind === "ptr");
  const privLo = privBytes > 0 ? "(bvsub s0_rsp " + bv64Int(privBytes) + ")" : "s0_rsp";
  const forbiddenPrefix =
    callerStackWindow !== null && callerStackWindow.forbiddenPrefixBytes > 8
      ? callerStackWindow.forbiddenPrefixBytes
      : 8;
  const retAddrHi = "(bvadd s0_rsp " + bv64Int(forbiddenPrefix) + ")";
  // Every x86-64 function entry has an 8-byte caller return-address slot at `[s0_rsp, s0_rsp + 8)`
  // (plus any private stack / red-zone window `[s0_rsp - privBytes, s0_rsp)`). Non-empty pointer
  // parameters (both read-only and writable) are ONLY excluded from `[privLo, retAddrHi)` — never
  // from any caller stack-argument or foreign ABI caller window (`extStackReadRegions` or
  // `--caller-stack-bytes`), which live in `s0_mem` so aliasing stores and loads are faithfully modeled.
  if (
    privBytes > 0 ||
    hasPtrParam ||
    extStackReadRegions.length > 0 ||
    (callerStackWindow !== null && callerStackWindow.windowBytes > 0)
  ) {
    preAsserts.push("(bvuge s0_rsp " + bv64Int(privBytes + 16) + ")");
    preAsserts.push("(bvule s0_rsp #xffffffffffff0000)");
    for (let i = 0; i < spec.params.length; i++) {
      const p = spec.params[i] as SpecParam;
      if (p.kind !== "ptr") continue;
      const pTerm = paramTerm(p.name);
      if (pTerm === null) continue;
      const spanInfo = ptrSpanTerms.get(p.name);
      const spanTerm = spanInfo !== undefined ? spanInfo.span : null;
      if (spanTerm !== null) {
        // A pointer that touches nothing (`span == 0`) may sit anywhere, including inside the
        // private stack or return-address slot: excluding it would omit valid empty inputs.
        preAsserts.push(
          "(or (bvule (bvadd " + pTerm + " " + spanTerm + ") " + privLo + ") (bvuge " + pTerm + " " + retAddrHi + ") (= " + spanTerm + " " + bv64Int(0) + "))",
        );
      }
    }
  }

  // Allowed memory spans for per-access bounds obligations under `--smt-only`.
  const readRegions: { lo: string; hi: string }[] = [...extStackReadRegions];
  const writeRegions: { lo: string; hi: string }[] = [];
  if (callerStackWindow !== null && callerStackWindow.windowBytes > 0) {
    const cLo =
      callerStackWindow.forbiddenPrefixBytes === 0
        ? "s0_rsp"
        : "(bvadd s0_rsp " + bv64Int(callerStackWindow.forbiddenPrefixBytes) + ")";
    const cHi = "(bvadd s0_rsp " + bv64Int(callerStackWindow.forbiddenPrefixBytes + callerStackWindow.windowBytes) + ")";
    readRegions.push({ lo: cLo, hi: cHi });
    if (callerStackWindow.writable) {
      writeRegions.push({ lo: cLo, hi: cHi });
    }
  }
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind !== "ptr") continue;
    const pTerm = paramTerm(p.name);
    if (pTerm === null) continue;
    const pAlign = p.align !== undefined && p.align > 1 ? p.align : 1;
    if (pAlign > 1) {
      const alignPred = "(= (bvand " + pTerm + " " + bv64Int(pAlign - 1) + ") " + bv64Int(0) + ")";
      preAsserts.push(p.nullable ? "(or (= " + pTerm + " " + bv64Int(0) + ") " + alignPred + ")" : alignPred);
    }
    const spanInfo = ptrSpanTerms.get(p.name);
    const spanTerm = spanInfo !== undefined ? spanInfo.span : null;
    if (spanTerm === null) continue;
    const hi = "(bvadd " + pTerm + " " + spanTerm + ")";
    if (p.access === "read" || p.access === "readwrite") {
      readRegions.push({ lo: pTerm, hi });
    }
    if (p.access === "write" || p.access === "readwrite") {
      writeRegions.push({ lo: pTerm, hi });
    }
  }
  if (privBytes > 0) {
    readRegions.push({ lo: privLo, hi: "s0_rsp" });
    writeRegions.push({ lo: privLo, hi: "s0_rsp" });
  }
  // For PIE (`ET_DYN`), model an arbitrary signed 4 KiB page-aligned ASLR load slide `s0_pie_base`
  // so both upward and downward rebases are explored and no postcondition can rely on link-time
  // virtual addresses or address lower bounds. Only the relocated runtime image range
  // `[s0_pie_base + minPageVa, s0_pie_base + maxImageVa]` is constrained not to wrap 64-bit space.
  const jtIsPie = smtJtCtx !== null && smtJtCtx.isPie;
  if (jtIsPie && jumpTableCtx !== null) {
    baseHeader.push("(declare-const s0_pie_base (_ BitVec 64))");
    preAsserts.push("(= ((_ extract 11 0) s0_pie_base) #x000)");
    let minImageVa = jumpTableCtx.codeVa;
    let maxImageVa = jumpTableCtx.codeVa + bytes.length;
    for (let r = 0; r < jumpTableCtx.roRegions.length; r++) {
      const reg = jumpTableCtx.roRegions[r]!;
      if (reg.va < minImageVa) minImageVa = reg.va;
      const endVa = reg.va + reg.bytes.length;
      if (endVa > maxImageVa) maxImageVa = endVa;
    }
    const minPageVa = Math.floor(minImageVa / 4096) * 4096;
    const runtimeLo = "(bvadd s0_pie_base " + bv64Int(minPageVa) + ")";
    const runtimeHi = "(bvadd s0_pie_base " + bv64Int(maxImageVa) + ")";
    preAsserts.push("(bvuge " + runtimeHi + " " + runtimeLo + ")");
  }
  // Pin each unique certified read-only jump-table into `s0_mem`: small tables (<= 64 B) emit
  // per-byte `select` assertions; larger tables (> 64 B, e.g. 256-entry byte DFAs) emit compact
  // balanced-`ite` `define-fun` rodata lemmas attached on symbolic loads. Register every table
  // in `readRegions` only (never `writeRegions`), and assert every non-empty writable region is disjoint.
  const emittedRoByteVas = new Set<number>();
  const roNonVacuityAsserts: string[] = [];
  const roTableLemmas: X64RoTableLemmaSpec[] = [];
  const emittedByteFnNames = new Set<string>();
  const flushUsedByteFns = (): void => {
    for (let i = 0; i < roTableLemmas.length; i++) {
      const sp = roTableLemmas[i] as X64RoTableLemmaSpec;
      if (sp.byteFnUsed.used && !emittedByteFnNames.has(sp.byteFnName)) {
        emittedByteFnNames.add(sp.byteFnName);
        baseHeader.push(sp.byteFnDef);
      }
    }
  };
  for (let rt = 0; rt < roTables.length; rt++) {
    const tbl = roTables[rt]!;
    if (tbl.bytes.length === 0) continue;
    const tLo = x64RelocVaExpr(tbl.va, jtIsPie);
    const tHi = x64RelocVaExpr(tbl.va + tbl.bytes.length, jtIsPie);
    readRegions.push({ lo: tLo, hi: tHi });
    if (tbl.bytes.length <= RO_TABLE_BYTE_PIN_THRESHOLD) {
      for (let b = 0; b < tbl.bytes.length; b++) {
        const byteVa = tbl.va + b;
        if (emittedRoByteVas.has(byteVa)) continue;
        emittedRoByteVas.add(byteVa);
        preAsserts.push("(= (select s0_mem " + x64RelocVaExpr(byteVa, jtIsPie) + ") " + bvLit(tbl.bytes[b] as number, 8) + ")");
      }
    } else {
      const tblIdx = roTableLemmas.length;
      const es = tbl.entrySize;
      let entryFnName: string | null = null;
      if ((es === 4 || es === 8) && tbl.bytes.length % es === 0) {
        const entryCount = tbl.bytes.length / es;
        const entryLits: string[] = [];
        for (let e = 0; e < entryCount; e++) {
          let hex = "#x";
          for (let b = es - 1; b >= 0; b--) {
            const v = (tbl.bytes[e * es + b] as number) & 0xff;
            hex += (v < 16 ? "0" : "") + v.toString(16);
          }
          entryLits.push(hex);
        }
        entryFnName = "ro_tbl_" + String(tblIdx);
        const body = buildBalancedIteBvTable(entryLits, "idx", bv64Int);
        baseHeader.push("(define-fun " + entryFnName + " ((idx (_ BitVec 64))) (_ BitVec " + String(es * 8) + ") " + body + ")");
      }
      const byteLits: string[] = [];
      for (let b = 0; b < tbl.bytes.length; b++) {
        byteLits.push(bvLit(tbl.bytes[b] as number, 8));
        const byteVa = tbl.va + b;
        if (!emittedRoByteVas.has(byteVa)) {
          emittedRoByteVas.add(byteVa);
          roNonVacuityAsserts.push("(= (select s0_mem " + x64RelocVaExpr(byteVa, jtIsPie) + ") " + bvLit(tbl.bytes[b] as number, 8) + ")");
        }
      }
      const byteFnName = "ro_tbl_b_" + String(tblIdx);
      const byteBody = buildBalancedIteBvTable(byteLits, "off", bv64Int);
      const byteFnDef = "(define-fun " + byteFnName + " ((off (_ BitVec 64))) (_ BitVec 8) " + byteBody + ")";
      roTableLemmas.push({
        va: tbl.va,
        byteLen: tbl.bytes.length,
        entrySize: es,
        entryFnName,
        byteFnName,
        byteFnDef,
        byteFnUsed: { used: false },
      });
    }
    for (let wr = 0; wr < writeRegions.length; wr++) {
      const wReg = writeRegions[wr] as { lo: string; hi: string };
      // Only non-empty writable regions (`lo != hi`) must be disjoint from read-only jump tables;
      // a zero-length pointer (`lo == hi`) touches nothing and may sit anywhere, including inside a table.
      preAsserts.push(
        "(or (= " + wReg.lo + " " + wReg.hi + ") (bvule " + wReg.hi + " " + tLo + ") (bvuge " + wReg.lo + " " + tHi + "))",
      );
    }
  }

  function buildSingleMemAccessBoundsGoal(acc: RecordedMemAccess): string {
    const regions = acc.write ? writeRegions : readRegions;
    if (regions.length === 0) return "false";
    const spanInRegionsExpr = (startAddr: string, widthSmt: string): string => {
      const endAddr = "(bvadd " + startAddr + " " + widthSmt + ")";
      const noWrap = "(bvuge " + endAddr + " " + startAddr + ")";
      const inAny: string[] = [];
      for (let r = 0; r < regions.length; r++) {
        const reg = regions[r] as { lo: string; hi: string };
        inAny.push("(and (bvuge " + startAddr + " " + reg.lo + ") (bvule " + endAddr + " " + reg.hi + "))");
      }
      const inRegions = inAny.length === 1 ? (inAny[0] as string) : "(or " + inAny.join(" ") + ")";
      return "(and " + noWrap + " " + inRegions + ")";
    };
    const spanInRegions = (startAddr: string, widthBytes: number): string =>
      spanInRegionsExpr(startAddr, bv64Int(widthBytes));
    if (acc.widthExpr !== undefined) {
      return spanInRegionsExpr(acc.addr, acc.widthExpr);
    }
    if (acc.maskExpr !== undefined && acc.broadcastMaskBits !== undefined) {
      // Masked EVEX memory broadcasts (`vpbroadcastb/d/q`, `vbroadcasti32x4`) suppress faults
      // iff every low `broadcastMaskBits` bit of `k[maskReg]` is 0.
      const nBits = acc.broadcastMaskBits;
      const activeSlice = nBits === 64 ? acc.maskExpr : "((_ extract " + String(nBits - 1) + " 0) " + acc.maskExpr + ")";
      const anyActive = "(not (= " + activeSlice + " " + bvZeroN(nBits) + "))";
      return "(=> " + anyActive + " " + spanInRegions(acc.addr, acc.width) + ")";
    }
    if (acc.maskExpr !== undefined && acc.elemBytes !== undefined) {
      // EVEX masked memory fault suppression: check bounds only for active lanes (`k[i] == 1`),
      // and check alignment only when at least one active lane bit is 1 (Intel SDM Vol. 2A).
      const nLanes = acc.width / acc.elemBytes;
      const laneChecks: string[] = [];
      for (let i = 0; i < nLanes; i++) {
        const bitOn = "(= ((_ extract " + String(i) + " " + String(i) + ") " + acc.maskExpr + ") #b1)";
        const laneAddr = i === 0 ? acc.addr : "(bvadd " + acc.addr + " " + bv64Int(i * acc.elemBytes) + ")";
        const laneNoWrap = i === 0 ? "true" : "(bvuge " + laneAddr + " " + acc.addr + ")";
        laneChecks.push("(=> " + bitOn + " (and " + laneNoWrap + " " + spanInRegions(laneAddr, acc.elemBytes) + "))");
      }
      if (acc.requiredAlign > 1) {
        const activeSlice = nLanes === 64 ? acc.maskExpr : "((_ extract " + String(nLanes - 1) + " 0) " + acc.maskExpr + ")";
        const anyActive = "(not (= " + activeSlice + " " + bvZeroN(nLanes) + "))";
        const alignOk = "(= (bvand " + acc.addr + " " + bv64Int(acc.requiredAlign - 1) + ") #x0000000000000000)";
        laneChecks.push("(=> " + anyActive + " " + alignOk + ")");
      }
      return laneChecks.length === 1 ? (laneChecks[0] as string) : "(and " + laneChecks.join(" ") + ")";
    }
    const bounds = spanInRegions(acc.addr, acc.width);
    if (acc.requiredAlign > 1) {
      const alignOk = "(= (bvand " + acc.addr + " " + bv64Int(acc.requiredAlign - 1) + ") #x0000000000000000)";
      return "(and " + bounds + " " + alignOk + ")";
    }
    return bounds;
  }

  function buildMemBoundsQfPart(
    header: readonly string[],
    preInv: string | null,
    accDefs: readonly string[],
    pathSnap: readonly string[],
    boundsGoal: string,
  ): string[] | null {
    const isLinearBvClause = (s: string): boolean =>
      s.indexOf("(forall ") < 0 &&
      s.indexOf("(exists ") < 0 &&
      !/\b(?:bvand|bvor|bvxor|bvshl|bvlshr|bvashr|bvmul|bvudiv|bvurem|bvsdiv|bvsrem|bvslt|bvsle|bvsgt|bvsge|bvnot|bvneg|extract|concat|zero_extend|sign_extend)\b/.test(s);

    // Collect definitions indexed by LHS symbol (`(= sym rhs)`) for backward dependency slicing.
    const defBySym = new Map<string, string>();
    for (let i = 0; i < accDefs.length; i++) {
      const d = accDefs[i] as string;
      if (d.startsWith("(= ")) {
        const sp = d.indexOf(" ", 3);
        if (sp > 3) defBySym.set(d.slice(3, sp), d);
      }
    }

    const neededDefs = new Set<string>();
    const queue: string[] = [boundsGoal];
    const linearPath: string[] = [];
    for (let i = 0; i < pathSnap.length; i++) {
      const p = pathSnap[i] as string;
      // Include a path condition only if all its transitive defs are linear 64-bit BV.
      const subSeen = new Set<string>();
      const subQ: string[] = [p];
      let allLin = isLinearBvClause(p);
      while (allLin && subQ.length > 0) {
        const cur = subQ.pop() as string;
        const toks = cur.match(/\b[a-zA-Z_][a-zA-Z0-9_]*\b/g);
        if (toks === null) continue;
        for (let t = 0; t < toks.length; t++) {
          const sym = toks[t] as string;
          if (subSeen.has(sym)) continue;
          const d = defBySym.get(sym);
          if (d !== undefined) {
            subSeen.add(sym);
            if (!isLinearBvClause(d)) {
              allLin = false;
              break;
            }
            subQ.push(d);
          }
        }
      }
      if (allLin) {
        linearPath.push(p);
        queue.push(p);
      }
    }

    const visited = new Set<string>();
    while (queue.length > 0) {
      const cur = queue.pop() as string;
      const toks = cur.match(/\b[a-zA-Z_][a-zA-Z0-9_]*\b/g);
      if (toks === null) continue;
      for (let t = 0; t < toks.length; t++) {
        const sym = toks[t] as string;
        if (visited.has(sym)) continue;
        visited.add(sym);
        const d = defBySym.get(sym);
        if (d !== undefined) {
          if (!isLinearBvClause(d)) continue;
          neededDefs.add(d);
          queue.push(d);
        }
      }
    }

    const goalMentionsVec = boundsGoal.indexOf("zmm") >= 0 || boundsGoal.indexOf("ymm") >= 0 || boundsGoal.indexOf("xmm") >= 0;
    const assertLines: string[] = [];
    for (let i = 0; i < preAsserts.length; i++) {
      const parts = splitTopAnds(preAsserts[i] as string);
      for (let j = 0; j < parts.length; j++) {
        const c = parts[j] as string;
        if (c.indexOf("(forall ") >= 0 || c.indexOf("(exists ") >= 0 || c.indexOf("fold_") >= 0) continue;
        if (!goalMentionsVec && (c.indexOf("zmm") >= 0 || c.indexOf("ymm") >= 0 || c.indexOf("xmm") >= 0)) continue;
        assertLines.push("(assert " + c + ")");
      }
    }
    if (preInv !== null) {
      const flatInv: string[] = [];
      const invStack: string[] = [preInv];
      while (invStack.length > 0) {
        const cur = invStack.pop() as string;
        const ps = splitTopAnds(cur);
        if (ps.length > 1) {
          for (let k = ps.length - 1; k >= 0; k--) invStack.push(ps[k] as string);
        } else {
          flatInv.push(cur);
        }
      }
      for (let j = 0; j < flatInv.length; j++) {
        const c = flatInv[j] as string;
        if (c === "(= s0_mem s0_mem)") continue;
        if (c.indexOf("(forall ") >= 0 || c.indexOf("(exists ") >= 0 || c.indexOf("fold_") >= 0) continue;
        if (!goalMentionsVec && (c.indexOf("zmm") >= 0 || c.indexOf("ymm") >= 0 || c.indexOf("xmm") >= 0)) continue;
        assertLines.push("(assert " + c + ")");
      }
    }
    for (let i = 0; i < accDefs.length; i++) {
      const d = accDefs[i] as string;
      if (neededDefs.has(d)) assertLines.push("(assert " + d + ")");
    }
    for (let i = 0; i < linearPath.length; i++) assertLines.push("(assert " + (linearPath[i] as string) + ")");
    assertLines.push("(assert (not " + boundsGoal + "))");
    const usedBody = assertLines.join("\n");
    const usedSyms = new Set<string>();
    const bodyToks = usedBody.match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g);
    if (bodyToks !== null) {
      for (let i = 0; i < bodyToks.length; i++) usedSyms.add(bodyToks[i] as string);
    }
    const qLines: string[] = ["(set-logic QF_AUFBV)", "(set-option :produce-models false)"];
    for (let i = 0; i < header.length; i++) {
      const h = header[i] as string;
      if (h.startsWith("(set-logic ") || h.startsWith("(set-option ")) continue;
      const mDecl = h.match(/^\(declare-const ([A-Za-z_][A-Za-z0-9_]*) /);
      if (mDecl !== null && !usedSyms.has(mDecl[1] as string)) continue;
      qLines.push(h);
    }
    for (let i = 0; i < assertLines.length; i++) qLines.push(assertLines[i] as string);
    qLines.push("(check-sat)");
    return qLines;
  }

  function emitMemBoundsVcsForExits(
    vcPrefix: string,
    extraDecls: readonly string[],
    preInv: string | null,
    exits: readonly SymState[],
  ): { ok: true } | { ok: false; code: string; message: string } {
    // Always emit mandatory jump-table target exhaustiveness VCs (both standard and `--smt-only`)
    // so any missing or off-by-one bounds guard is refuted rather than silently dropped.
    const seenJt = new Set<string>();
    let jtIdx = 0;
    for (let e = 0; e < exits.length; e++) {
      const ex = exits[e] as SymState;
      for (let j = 0; j < ex.jumpTableChecks.length; j++) {
        const jc = ex.jumpTableChecks[j] as RecordedX64JumpTableCheck;
        const key = String(jc.jmpOffset) + "\0" + jc.targetBv + "\0" + jc.pathSnapshot.join("\0");
        if (seenJt.has(key)) continue;
        seenJt.add(key);
        const eqs: string[] = [];
        for (let k = 0; k < jc.allowedTargetVas.length; k++) {
          eqs.push("(= " + jc.targetBv + " " + (jc.allowedTargetVas[k] as string) + ")");
        }
        const goal = eqs.length === 1 ? (eqs[0] as string) : "(or " + eqs.join(" ") + ")";
        const jtDecls = ex.decls.slice(0, jc.declCount);
        const jtDefs = ex.defs.slice(0, jc.defCount);
        const jtRoLemmas = ex.rodataLemmas.slice(0, jc.roLemmaCount);
        const lines: string[] = [...baseHeader, ...extraDecls, ...jtDecls];
        for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
        if (preInv !== null) lines.push("(assert " + preInv + ")");
        for (let k = 0; k < jtDefs.length; k++) lines.push("(assert " + (jtDefs[k] as string) + ")");
        for (let k = 0; k < jtRoLemmas.length; k++) lines.push("(assert " + (jtRoLemmas[k] as string) + ")");
        for (let k = 0; k < jc.pathSnapshot.length; k++) lines.push("(assert " + (jc.pathSnapshot[k] as string) + ")");
        lines.push("(assert (not " + goal + "))");
        lines.push("(check-sat)");
        const pushed = pushVc("vc_jt_exhaust_" + vcPrefix + "_" + String(jtIdx), "proof", lines);
        if (!pushed.ok) return pushed;
        jtIdx += 1;
      }
    }
    if (!smtOnly) return { ok: true };
    const seen = new Set<string>();
    let idx = 0;
    for (let e = 0; e < exits.length; e++) {
      const ex = exits[e] as SymState;
      for (let a = 0; a < ex.memAccesses.length; a++) {
        const acc = ex.memAccesses[a] as RecordedMemAccess;
        const dedupKey =
          acc.addr +
          "\0" +
          String(acc.width) +
          "\0" +
          (acc.widthExpr ?? "") +
          "\0" +
          (acc.maskExpr ?? "") +
          "\0" +
          String(acc.elemBytes ?? 0) +
          "\0" +
          String(acc.broadcastMaskBits ?? 0) +
          "\0" +
          String(acc.requiredAlign) +
          "\0" +
          (acc.write ? "w" : "r") +
          "\0" +
          acc.pathSnapshot.join("\0");
        if (seen.has(dedupKey)) continue;
        seen.add(dedupKey);
        const boundsGoal = buildSingleMemAccessBoundsGoal(acc);
        const accDecls = ex.decls.slice(0, acc.declCount);
        const accDefs = ex.defs.slice(0, acc.defCount);
        const header = [...baseHeader, ...extraDecls, ...accDecls];
        const bLines: string[] = [...header];
        for (let k = 0; k < preAsserts.length; k++) bLines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < foldAxioms.length; k++) bLines.push("(assert " + (foldAxioms[k] as string) + ")");
        if (preInv !== null) bLines.push("(assert " + preInv + ")");
        for (let k = 0; k < accDefs.length; k++) bLines.push("(assert " + (accDefs[k] as string) + ")");
        for (let k = 0; k < acc.pathSnapshot.length; k++) bLines.push("(assert " + (acc.pathSnapshot[k] as string) + ")");
        bLines.push("(assert (not " + boundsGoal + "))");
        bLines.push("(check-sat)");
        let bQfParts: string[][] | undefined;
        if (acc.requiredAlign <= 1) {
          if (acc.maskExpr !== undefined && acc.broadcastMaskBits === undefined) {
            // Sound contiguous-span pre-lemma: if the full `[acc.addr, acc.addr + acc.width)`
            // vector is unconditionally in bounds (1 query), every masked lane follows in ~10 ms
            // from just `(acc.addr, region.lo, region.hi)` via `reduction-check.ts` chaining.
            const unmaskedAcc: RecordedMemAccess = { ...acc, maskExpr: undefined, elemBytes: undefined };
            const fullSpanGoal = buildSingleMemAccessBoundsGoal(unmaskedAcc);
            const spanPart = buildMemBoundsQfPart(header, preInv, accDefs, acc.pathSnapshot, fullSpanGoal);
            const bConjs = splitTopAnds(boundsGoal);
            if (spanPart !== null && bConjs.length > 0) {
              const built: string[][] = [spanPart];
              const declLines: string[] = [];
              for (let hi = 0; hi < header.length; hi++) {
                const hl = header[hi] as string;
                if (
                  hl.startsWith("(set-logic ") ||
                  hl.startsWith("(set-option ") ||
                  hl.indexOf("(Array ") >= 0 ||
                  hl.indexOf("(declare-fun ") >= 0 ||
                  hl.indexOf("BitVec 512") >= 0 ||
                  hl.indexOf("BitVec 256") >= 0 ||
                  hl.indexOf("BitVec 128") >= 0
                ) {
                  continue;
                }
                declLines.push(hl);
              }
              const pickDeclsFor = (exprs: readonly string[]): string[] => {
                const syms = new Set<string>();
                for (let ei = 0; ei < exprs.length; ei++) {
                  const s = exprs[ei] as string;
                  const toks = s.match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g);
                  if (toks !== null) for (let ti = 0; ti < toks.length; ti++) syms.add(toks[ti] as string);
                }
                const out: string[] = [];
                for (let di = 0; di < declLines.length; di++) {
                  const dl = declLines[di] as string;
                  if (dl.startsWith("(declare-const ")) {
                    const sp = dl.indexOf(" ", 15);
                    if (sp > 15 && !syms.has(dl.slice(15, sp))) continue;
                  }
                  out.push(dl);
                }
                return out;
              };
              for (let ci = 0; ci < bConjs.length; ci++) {
                const bc = bConjs[ci] as string;
                const mLane = bc.match(/^\(=> \(= \(\(_ extract \d+ \d+\) [A-Za-z0-9_]+\) #b1\) (.+)\)$/);
                if (mLane !== null) {
                  // Prove the unconditional lane bounds in pure 64-bit QF_BV (discharges via LIA in ~20 ms),
                  // then discharge the mask-guarded implication as a propositional tautology (~10 ms).
                  const laneBounds = mLane[1] as string;
                  built.push([
                    "(set-logic QF_BV)",
                    "(set-option :produce-models false)",
                    ...pickDeclsFor([fullSpanGoal, laneBounds]),
                    "(assert " + fullSpanGoal + ")",
                    "(assert (not " + laneBounds + "))",
                    "(check-sat)",
                  ]);
                  built.push([
                    "(set-logic QF_BV)",
                    "(set-option :produce-models false)",
                    ...pickDeclsFor([laneBounds, bc]),
                    "(assert " + laneBounds + ")",
                    "(assert (not " + bc + "))",
                    "(check-sat)",
                  ]);
                } else {
                  built.push([
                    "(set-logic QF_BV)",
                    "(set-option :produce-models false)",
                    ...pickDeclsFor([fullSpanGoal, bc]),
                    "(assert " + fullSpanGoal + ")",
                    "(assert (not " + bc + "))",
                    "(check-sat)",
                  ]);
                }
              }
              bQfParts = built;
            }
          } else {
            const p = buildMemBoundsQfPart(header, preInv, accDefs, acc.pathSnapshot, boundsGoal);
            if (p !== null) bQfParts = [p];
          }
        }
        const bPushed = pushVc("vc_" + vcPrefix + "_mem_bounds_" + String(idx), "proof", bLines, bQfParts);
        idx += 1;
        if (!bPushed.ok) return bPushed;
      }
    }
    return { ok: true };
  }

  // Declare guarded fold functions + axioms (`n < count`, `count < 2^64 - 1`)
  const nextQuantId = { n: 0 };
  const ctxBase: LowerCtx = {
    spec,
    entryState: entry.st,
    curState: entry.st,
    callerStackWindow,
    paramBindings,
    paramTerms,
    paramDelta,
    retBindings,
    retDelta,
    retExprs,
    letTerms: new Map<string, string>(),
    vars: new Map<string, string>(),
    accTerm: null,
    elemTerm: null,
    elem2Term: null,
    accSort: null,
    elemSort: null,
    foldFnNames,
    nextQuantId,
    termBudget,
    hasInvariants: hints !== null && hints.invariants.length > 0,
  };
  const foldAxioms: string[] = [];
  const foldAxiomsByName = new Map<string, string[]>();
  const foldNonVacuityAxioms: string[] = [];
  const foldInfos: FoldAxiomInfo[] = [];
  const postFolds: { index: number; fold: SpecFold; cntTerm: string; ptrTerm: string; ptr2Term: string | null }[] = [];
  const pendingSafetyVcs: { name: string; premiseCount: number | null; includeFoldNames: ReadonlySet<string> | "all"; goal: string }[] = [];
  const foldSafetyVcs: { name: string; reqStage: number | null; includeFoldNames: ReadonlySet<string> | "all"; goal: string }[] = [];
  const usedFolds = collectUsedFoldNames(spec, hints);
  const foldEarliestReq = computeFoldEarliestRequiresUse(spec);
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i] as SpecFold;
    if (!usedFolds.has(f.name)) continue;
    const reqStage = foldEarliestReq.get(f.name) ?? null;
    const cntExpr = foldCountSpecExpr(f);
    const cntLowered = lowerExprChecked(cntExpr, ctxBase);
    const ptrTerm = paramTerm(f.ptr);
    if (cntLowered === null || ptrTerm === null) {
      return { ok: false, code: "prove-binding-error", message: `fold '${f.name}' missing pointer or count binding` };
    }
    const cntSort = exprSort(cntExpr, ctxBase);
    const cntTerm = cntSort === "u64" ? cntLowered.term : "((_ zero_extend " + String(64 - sortWidth(cntSort)) + ") " + cntLowered.term + ")";
    const cntFoldNames = collectFoldsReferencedByPremiseStage(spec, cntExpr, reqStage);
    if (cntLowered.safe !== "true") {
      foldSafetyVcs.push({
        name: "vc_fold_" + String(i) + "_count_div_zero",
        reqStage,
        includeFoldNames: cntFoldNames,
        goal: cntLowered.safe,
      });
    }
    const ptr2Name = f.ptr2 ?? null;
    const ptr2Term = ptr2Name !== null ? paramTerm(ptr2Name) : null;
    if (ptr2Name !== null && ptr2Term === null) {
      return { ok: false, code: "prove-lower-error", message: `fold '${f.name}' references unbound ptr2 '${ptr2Name}'` };
    }
    // Emit `count < UINT64_MAX` as a proof obligation (never an assumption in `preAsserts`)
    // so expression-valued fold counts cannot silently exclude failing inputs from the proof domain.
    foldSafetyVcs.push({
      name: "vc_fold_" + String(i) + "_count_bound",
      reqStage,
      includeFoldNames: cntFoldNames,
      goal: "(bvult " + cntTerm + " #xffffffffffffffff)",
    });
    if (foldMemKind(f) === "post") {
      postFolds.push({ index: i, fold: f, cntTerm, ptrTerm, ptr2Term });
      continue;
    }
    // Always use generated sequential SMT identifiers so untrusted spec names never reach SMT-LIB2.
    const fnName = "fold_" + String(i);
    foldFnNames.set(f.name, fnName);
    baseHeader.push("(declare-fun " + fnName + " ((_ BitVec 64)) " + smtSortOf(f.sort) + ")");
    const initLowered = lowerExprChecked(f.init, ctxBase);
    if (initLowered === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering fold '${f.name}' init` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' init` };
    }
    if (initLowered.safe !== "true") {
      foldSafetyVcs.push({
        name: "vc_fold_" + String(i) + "_init_div_zero",
        reqStage,
        includeFoldNames: "all",
        goal: initLowered.safe,
      });
    }
    const baseAssert = "(= (" + fnName + " " + bv64Int(0) + ") " + initLowered.term + ")";
    foldAxioms.push(baseAssert);
    foldNonVacuityAxioms.push(baseAssert);
    const elemWidth = foldElemWidth(f.elem);
    const stepIdx = "fn_" + String(i);
    const stepOff = elemWidth === 1 ? stepIdx : "(bvmul " + stepIdx + " " + bv64Int(elemWidth) + ")";
    ctxBase.accTerm = "(" + fnName + " " + stepIdx + ")";
    ctxBase.elemTerm = loadMem(entry.st.mem, "(bvadd " + ptrTerm + " " + stepOff + ")", elemWidth);
    ctxBase.elem2Term = ptr2Term !== null ? loadMem(entry.st.mem, "(bvadd " + ptr2Term + " " + stepOff + ")", elemWidth) : null;
    ctxBase.idxTerm = stepIdx;
    ctxBase.accSort = f.sort;
    ctxBase.elemSort = foldElemSort(f.elem);
    ctxBase.foldStepIdx = { smtVar: stepIdx, smtSort: "(_ BitVec 64)", guard: "(bvult " + stepIdx + " " + cntTerm + ")" };
    const stepLowered = lowerExprChecked(f.step, ctxBase);
    ctxBase.accTerm = null;
    ctxBase.elemTerm = null;
    ctxBase.elem2Term = null;
    ctxBase.idxTerm = null;
    ctxBase.accSort = null;
    ctxBase.elemSort = null;
    ctxBase.foldStepIdx = null;
    if (stepLowered === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering fold '${f.name}' step` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' step` };
    }
    if (stepLowered.safe !== "true") {
      foldSafetyVcs.push({
        name: "vc_fold_" + String(i) + "_step_div_zero",
        reqStage,
        includeFoldNames: "all",
        goal: "(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + cntTerm + ") " + stepLowered.safe + "))",
      });
    }
    const stepBody = "(=> (bvult " + stepIdx + " " + cntTerm + ") (= (" + fnName + " (bvadd " + stepIdx + " " + bv64Int(1) + ")) " + stepLowered.term + "))";
    const stepAxiom = "(forall ((" + stepIdx + " (_ BitVec 64))) " + stepBody + ")";
    foldAxioms.push(stepAxiom);
    foldAxiomsByName.set(f.name, [baseAssert, stepAxiom]);
    foldNonVacuityAxioms.push("(forall ((" + stepIdx + " (_ BitVec 64))) (! " + stepBody + " :pattern ((" + fnName + " " + stepIdx + "))))");
    foldInfos.push({ fnName, stepIdx, baseAssert, stepBody });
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

  // Share `lets` as declared SMT constants (`let_I`) so chained lets stay O(N) instead of O(2^N).
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i] as (typeof spec.lets)[number];
    const lowered = lowerExprChecked(l.expr, ctxBase);
    if (lowered === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering let '${l.name}'` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower let '${l.name}'` };
    }
    if (lowered.safe !== "true") {
      // `lets` are evaluated before `requires` in `spec-eval`, so their divisors must be non-zero
      // given only parameter bounds and prior lets (never assuming `requires` or the let itself).
      pendingSafetyVcs.push({
        name: "vc_let_" + String(i) + "_div_zero",
        premiseCount: preAsserts.length,
        includeFoldNames: "all",
        goal: lowered.safe,
      });
    }
    const letSym = "let_" + String(i);
    baseHeader.push("(declare-const " + letSym + " " + smtSortOf(l.sort) + ")");
    const pushedLet = pushPreAssertBounded("(= " + letSym + " " + lowered.term + ")", `let '${l.name}'`);
    if (!pushedLet.ok) return pushedLet;
    ctxBase.letTerms.set(l.name, letSym);
  }

  // Lower requires using O(1) shared prefix lengths (never copying `preAsserts` per clause).
  const preAssertsBeforeRequiresCount = preAsserts.length;
  const neededReqStages = new Set<number>();
  for (let i = 0; i < foldSafetyVcs.length; i++) {
    const stg = foldSafetyVcs[i]!.reqStage;
    if (stg !== null && stg >= 0) neededReqStages.add(stg);
  }
  const reqPrefixLens = new Map<number, number>();
  for (let i = 0; i < spec.requires.length; i++) {
    if (neededReqStages.has(i)) reqPrefixLens.set(i, preAsserts.length);
    const req = lowerExprChecked(spec.requires[i] as SpecExpr, ctxBase);
    if (req === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering requires[${String(i)}]` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower requires[${String(i)}]` };
    }
    if (req.safe !== "true") {
      pendingSafetyVcs.push({
        name: "vc_requires_" + String(i) + "_div_zero",
        premiseCount: preAsserts.length,
        includeFoldNames: "all",
        goal: req.safe,
      });
    }
    const pushedReq = pushPreAssertBounded(req.term, `requires[${String(i)}]`);
    if (!pushedReq.ok) return pushedReq;
  }
  for (let i = 0; i < foldSafetyVcs.length; i++) {
    const fv = foldSafetyVcs[i]!;
    const premiseCount =
      fv.reqStage === null
        ? null
        : fv.reqStage < 0
          ? preAssertsBeforeRequiresCount
          : (reqPrefixLens.get(fv.reqStage) ?? preAssertsBeforeRequiresCount);
    pendingSafetyVcs.push({
      name: fv.name,
      premiseCount,
      includeFoldNames: fv.includeFoldNames,
      goal: fv.goal,
    });
  }

  const vcs: SmtVc[] = [];
  let totalSmtChars = 0;
  function pushVc(name: string, kind: SmtVcKind, lines: string[], qfParts?: string[][], exactConjunctSplit?: boolean): { ok: true } | { ok: false; code: string; message: string } {
    const vc = makeVc(name, kind, lines, qfParts, exactConjunctSplit);
    if (vc === null || totalSmtChars + vc.smt2.length > MAX_TOTAL_SMT_CHARS) {
      return { ok: false, code: "prove-term-budget", message: `SMT-LIB2 output exceeded size budget on VC '${name}'` };
    }
    totalSmtChars += vc.smt2.length;
    vcs.push(vc);
    return { ok: true };
  }

  // Promote any FP NaN declarations/constraints created while lowering spec `lets` and `requires`
  // directly into `baseHeader` / `preAsserts` so every VC (non-vacuity, safety, entry, AND cutpoint) inherits them.
  const preHasFpNanApprox = entry.st.decls.length > 0;
  for (let i = 0; i < entry.st.decls.length; i++) baseHeader.push(entry.st.decls[i] as string);
  for (let i = 0; i < entry.st.path.length; i++) preAsserts.push(entry.st.path[i] as string);
  entry.st.decls.length = 0;
  entry.st.path.length = 0;

  // VC 0: Non-vacuity check (MUST be `sat`; never constrains fold counts to a fixed value;
  // includes certified bytes of large jump tables so preconditions contradicting them fail closed)
  const nvLines: string[] = [...baseHeader];
  for (let i = 0; i < preAsserts.length; i++) nvLines.push("(assert " + (preAsserts[i] as string) + ")");
  for (let i = 0; i < roNonVacuityAsserts.length; i++) nvLines.push("(assert " + (roNonVacuityAsserts[i] as string) + ")");
  for (let i = 0; i < foldNonVacuityAxioms.length; i++) nvLines.push("(assert " + (foldNonVacuityAxioms[i] as string) + ")");
  nvLines.push("(check-sat)");
  const nvPush = pushVc("vc_non_vacuity", "non_vacuity", nvLines);
  if (!nvPush.ok) return nvPush;

  // Div/rem-by-zero and fold-bound safety VCs for `folds`, `lets`, and `requires`.
  if (pendingSafetyVcs.length > 0) {
    const preAssertPrefixChars: number[] = new Array<number>(preAsserts.length + 1);
    preAssertPrefixChars[0] = 0;
    for (let k = 0; k < preAsserts.length; k++) {
      preAssertPrefixChars[k + 1] = (preAssertPrefixChars[k] as number) + (preAsserts[k] as string).length + 10;
    }
    let totalPremiseOblChars = 0;
    for (let i = 0; i < pendingSafetyVcs.length; i++) {
      const sv = pendingSafetyVcs[i]!;
      const limit = sv.premiseCount !== null ? sv.premiseCount : preAsserts.length;
      totalPremiseOblChars += (preAssertPrefixChars[limit] as number) + sv.goal.length + 32;
      if (totalPremiseOblChars > MAX_PREMISE_OBL_WORK_CHARS) {
        return {
          ok: false,
          code: "prove-term-budget",
          message: `cumulative premise obligation budget (${String(MAX_PREMISE_OBL_WORK_CHARS)} chars) exceeded at VC '${sv.name}'`,
        };
      }
      const lines: string[] = [...baseHeader];
      for (let k = 0; k < limit; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
      if (sv.includeFoldNames === "all") {
        for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
      } else if (sv.includeFoldNames.size > 0) {
        for (const fname of sv.includeFoldNames) {
          const axs = foldAxiomsByName.get(fname);
          if (axs !== undefined) {
            for (let k = 0; k < axs.length; k++) lines.push("(assert " + (axs[k] as string) + ")");
          }
        }
      }
      lines.push("(assert (not " + sv.goal + "))");
      lines.push("(check-sat)");
      const pushed = pushVc(sv.name, "proof", lines);
      if (!pushed.ok) return pushed;
    }
  }

  function lowerPostClauses(curState: SymState): string[] | null {
    const postFoldNames = postFolds.length > 0 ? new Map<string, string>(ctxBase.foldFnNames) : ctxBase.foldFnNames;
    const ctx: LowerCtx = { ...ctxBase, curState, foldFnNames: postFoldNames, vars: new Map<string, string>() };
    const clauses: string[] = [];
    for (let pf = 0; pf < postFolds.length; pf++) {
      const entryPf = postFolds[pf]!;
      const f = entryPf.fold;
      const fnName = "fold_post_" + String(entryPf.index) + "_" + String(curState.nextSym.n);
      curState.nextSym.n += 1;
      postFoldNames.set(f.name, fnName);
      curState.decls.push("(declare-fun " + fnName + " ((_ BitVec 64)) " + smtSortOf(f.sort) + ")");
      const initLowered = lowerExprChecked(f.init, ctx);
      if (initLowered === null) return null;
      if (initLowered.safe !== "true") clauses.push(initLowered.safe);
      curState.path.push("(= (" + fnName + " " + bv64Int(0) + ") " + initLowered.term + ")");
      const elemWidth = foldElemWidth(f.elem);
      const stepIdx = "pfn_" + String(entryPf.index);
      const stepOff = elemWidth === 1 ? stepIdx : "(bvmul " + stepIdx + " " + bv64Int(elemWidth) + ")";
      ctx.accTerm = "(" + fnName + " " + stepIdx + ")";
      ctx.elemTerm = loadMem(curState.mem, "(bvadd " + entryPf.ptrTerm + " " + stepOff + ")", elemWidth);
      ctx.elem2Term = entryPf.ptr2Term !== null ? loadMem(curState.mem, "(bvadd " + entryPf.ptr2Term + " " + stepOff + ")", elemWidth) : null;
      ctx.idxTerm = stepIdx;
      ctx.accSort = f.sort;
      ctx.elemSort = foldElemSort(f.elem);
      ctx.foldStepIdx = { smtVar: stepIdx, smtSort: "(_ BitVec 64)", guard: "(bvult " + stepIdx + " " + entryPf.cntTerm + ")" };
      const stepLowered = lowerExprChecked(f.step, ctx);
      ctx.accTerm = null;
      ctx.elemTerm = null;
      ctx.elem2Term = null;
      ctx.idxTerm = null;
      ctx.accSort = null;
      ctx.elemSort = null;
      ctx.foldStepIdx = null;
      if (stepLowered === null) return null;
      if (stepLowered.safe !== "true") {
        clauses.push("(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + entryPf.cntTerm + ") " + stepLowered.safe + "))");
      }
      curState.path.push(
        "(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + entryPf.cntTerm + ") (= (" + fnName + " (bvadd " + stepIdx + " " + bv64Int(1) + ")) " + stepLowered.term + ")))",
      );
    }
    // Stack discipline at exit: `ret` and non-call fragment exits must restore `rsp == s0_rsp`,
    // while a `call` fragment exit pushes an 8-byte return address so `rsp == s0_rsp - 8`.
    const curRsp = curState.regs.get("rsp") as string;
    const expectedRsp =
      curState.loc.kind === "returned" && curState.loc.exitedViaCall === true
        ? "(bvsub s0_rsp " + bv64Int(8) + ")"
        : "s0_rsp";
    clauses.push("(= " + curRsp + " " + expectedRsp + ")");
    for (let si = 0; si < curState.safetyObligations.length; si++) {
      clauses.push(curState.safetyObligations[si] as string);
    }
    if (curState.mem !== "s0_mem" && fragmentExitSet.size === 0) {
      for (let rb = 0; rb < 8; rb++) {
        const ra = rb === 0 ? "s0_rsp" : "(bvadd s0_rsp " + bv64Int(rb) + ")";
        clauses.push("(= (select " + curState.mem + " " + ra + ") (select s0_mem " + ra + "))");
      }
    }
    if (!eraseOnly) {
      const postStride = hints !== null && hints.forallStride !== undefined ? hints.forallStride : null;
      for (let i = 0; i < spec.ensures.length; i++) {
        const ensure = spec.ensures[i] as SpecExpr;
        const c = lowerExprChecked(postStride === null ? ensure : unrollForallGoals(ensure, postStride), ctx);
        if (c === null) return null;
        clauses.push(andSafe([c.safe, c.term]));
      }
    }
    if (spec.secrets !== undefined && spec.secrets !== null && spec.secrets.erase.memory.length > 0) {
      for (let i = 0; i < spec.secrets.erase.memory.length; i++) {
        const em = spec.secrets.erase.memory[i] as (typeof spec.secrets.erase.memory)[number];
        const varName = "erase_i_" + String(i);
        const loExpr = byteSpanRefToU64Expr(em.offBytes, spec.params);
        const lenExpr = byteSpanRefToU64Expr(em.lenBytes, spec.params);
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
        const c = lowerExprChecked(eraseQuant, ctx);
        if (c === null) return null;
        if (c.safe !== "true") clauses.push(c.safe);
        clauses.push(c.term);
      }
    }
    return clauses;
  }

  function lowerPost(curState: SymState): string | null {
    const clauses = lowerPostClauses(curState);
    if (clauses === null) return null;
    if (clauses.length === 0) return "true";
    return clauses.length === 1 ? (clauses[0] as string) : "(and " + clauses.join(" ") + ")";
  }

  if (spec.fpEnv !== undefined && spec.fpEnv !== null && !isValidX64FpEnv(spec.fpEnv)) {
    return {
      ok: false,
      code: "prove-fp-env-mismatch",
      message: `caller declares unsupported x86-64 FP environment (register=${String(spec.fpEnv.register)}, rounding_mode=${String(spec.fpEnv.rounding_mode)})`,
    };
  }
  const activeFpRm: FpRoundingMode = spec.fpEnv !== undefined && spec.fpEnv !== null ? spec.fpEnv.rounding_mode : "RNE";
  let calleeCtx: CalleeExecCtx | null = null;
  if (hints !== null && hints.calleeSummaries !== undefined && hints.calleeSummaries.length > 0) {
    const byTarget = new Map<number, CalleeSummaryHint>();
    for (let i = 0; i < hints.calleeSummaries.length; i++) {
      const cs = hints.calleeSummaries[i] as CalleeSummaryHint;
      const fpCompat = checkX64CalleeFpEnvCompatibility(spec, cs, activeFpRm, allowX64Fp);
      if (!fpCompat.ok) return fpCompat;
      byTarget.set(cs.target, cs);
    }
    calleeCtx = { byTarget, baseCtx: ctxBase, preCallSink: [] };
  }

  function emitPreCallVcs(
    prefix: string,
    extraDecls: readonly string[],
    preInv: string | null,
    preCalls: readonly PreCallObligation[],
  ): { ok: true } | { ok: false; code: string; message: string } {
    for (let i = 0; i < preCalls.length; i++) {
      const pc = preCalls[i] as PreCallObligation;
      const goal = pc.goals.length === 1 ? (pc.goals[0] as string) : "(and " + pc.goals.join(" ") + ")";
      const hdr = [...baseHeader, ...extraDecls, ...pc.decls];
      const qfFoldFrame = foldInfos.length > 0 ? buildFoldWithFrameAndPsadbwParts(hdr, preAsserts, foldInfos, preInv, pc.defs, pc.path, goal) : null;
      const qfParts = qfFoldFrame === null ? buildScalarQuantQfParts(hdr, preAsserts, preInv, pc.defs, pc.path, goal, ptrBases) : null;
      const qfFold = qfFoldFrame === null && qfParts === null ? buildFoldQfWeakeningLines(hdr, preAsserts, foldInfos, preInv, pc.defs, pc.path, goal) : null;
      const lines: string[] = [...hdr];
      for (let a = 0; a < preAsserts.length; a++) lines.push("(assert " + (preAsserts[a] as string) + ")");
      if (preInv !== null) lines.push("(assert " + preInv + ")");
      for (let f = 0; f < foldAxioms.length; f++) lines.push("(assert " + (foldAxioms[f] as string) + ")");
      for (let d = 0; d < pc.defs.length; d++) lines.push("(assert " + (pc.defs[d] as string) + ")");
      for (let p = 0; p < pc.path.length; p++) lines.push("(assert " + (pc.path[p] as string) + ")");
      lines.push("(assert (not " + goal + "))");
      lines.push("(check-sat)");
      const vcName = `${prefix}_precall_${String(i)}_${pc.siteOffset.toString(16)}`;
      const vc = makeVc(
        vcName,
        "proof",
        lines,
        qfParts !== null ? qfParts : qfFoldFrame !== null ? qfFoldFrame : qfFold !== null ? [qfFold] : undefined,
      );
      if (vc === null) return { ok: false, code: "prove-term-budget", message: `VC '${vcName}' exceeded size budget` };
      vcs.push(vc);
    }
    return { ok: true };
  }

  // Entry VCs: 0 -> {cutpoints, ret} (computed before auto-framing so loop-invariant prologue
  // values, such as broadcast SIMD constants or saved stack pointers, can be framed soundly).
  if (smtJtCtx !== null) {
    entry.st.codeVa = smtJtCtx.codeVa;
    entry.st.isPie = smtJtCtx.isPie;
  }
  if (roTableLemmas.length > 0) entry.st.roTableLemmas = roTableLemmas;
  entry.st.fpRoundingMode = activeFpRm;
  const entryRun = runAcyclic(insnMap, bytes.length, entry.st, stopOffsets, reqAlignByOffset, fragmentExitSet, calleeCtx, smtJtCtx, fpDecodedByOffset);
  if (!entryRun.ok) return entryRun;
  flushUsedByteFns();
  const entryPreRes = emitPreCallVcs("vc_entry", [], null, entryRun.preCalls);
  if (!entryPreRes.ok) return entryPreRes;

  // Sound opt-in loop auto-framing (`hints.autoFrame === true`): computes `mayWriteFromEntry(C)`
  // to a fixed point over ALL instructions reachable on ANY path from entry `0` to `C` (including
  // all cycles, predecessor SCCs, and `SCC(C)`). Registers not written on any such path are
  // appended as explicit `R == R_entry` conjuncts to `inv(C)`, so they are both discharged on
  // every incoming edge into `C` and assumed in fresh cutpoint states. Additionally, registers
  // written only in a straight-line prologue before `C` (never inside any cycle reaching `C`)
  // whose expanded value on every entry path to `C` is identical and depends only on entry
  // registers and constants are framed as `R == V_prologue` (still discharged on every incoming
  // edge into `C`).
  type AutoFrameSpec = {
    gprs: string[];
    vecs: string[];
    constGprs: { reg: string; term: string }[];
    constVecs: { reg: string; term: string }[];
    frameMem: boolean;
  };
  const autoFrameRegsByCutpoint = new Map<number, AutoFrameSpec>();
  if (hints !== null && hints.autoFrame === true && hints.invariants.length > 0) {
    const cfgSucc = new Map<number, number[]>();
    const cfgPred = new Map<number, number[]>();
    for (const [off, ins] of insnMap.entries()) {
      const succs: number[] = [];
      let isTerminator = false;
      for (let s = 0; s < ins.stmts.length; s++) {
        const st = ins.stmts[s] as IrStmt;
        if (st.kind === "ret") {
          isTerminator = true;
        } else if (st.kind === "branch") {
          isTerminator = true;
          if (insnMap.has(st.target)) succs.push(st.target);
        } else if (st.kind === "branchIndirect") {
          isTerminator = true;
          const tbl = smtJtCtx?.tablesByJmpOffset.get(off);
          if (tbl !== undefined) {
            const seenSucc = new Set<number>();
            for (let k = 0; k < tbl.targetOffsets.length; k++) {
              const tg = tbl.targetOffsets[k] as number;
              if (!seenSucc.has(tg) && insnMap.has(tg)) {
                seenSucc.add(tg);
                succs.push(tg);
              }
            }
          }
        } else if (st.kind === "jcc") {
          isTerminator = true;
          if (insnMap.has(st.target)) succs.push(st.target);
          if (insnMap.has(st.fallthrough)) succs.push(st.fallthrough);
        }
      }
      if (!isTerminator) {
        const nextOff = ins.offset + ins.length;
        if (insnMap.has(nextOff)) succs.push(nextOff);
      }
      cfgSucc.set(off, succs);
      for (let k = 0; k < succs.length; k++) {
        const dst = succs[k] as number;
        let preds = cfgPred.get(dst);
        if (preds === undefined) {
          preds = [];
          cfgPred.set(dst, preds);
        }
        preds.push(off);
      }
    }
    const collectWritten = (nodes: Set<number>): { gprs: Set<string>; vecs: Set<string>; writesMem: boolean } => {
      const gprs = new Set<string>();
      const vecs = new Set<string>();
      let writesMem = false;
      for (const node of nodes) {
        const ins = insnMap.get(node);
        if (ins === undefined) continue;
        if (ins.opName === "vzeroupper") {
          for (let v = 0; v < VEC_REG_LIST.length; v++) vecs.add(VEC_REG_LIST[v] as string);
        }
        for (let s = 0; s < ins.stmts.length; s++) {
          const st = ins.stmts[s] as IrStmt;
          if (st.kind === "writeReg") {
            const base = canonicalX64RegBase(st.place.reg) ?? st.place.reg;
            gprs.add(base);
          } else if (st.kind === "writeVec") {
            const v = canonicalVecReg(st.reg);
            if (v !== null) vecs.add(v);
          } else if (
            st.kind === "store" ||
            st.kind === "storeVec" ||
            st.kind === "storeMask" ||
            st.kind === "havocMem" ||
            st.kind === "sideEffect"
          ) {
            writesMem = true;
          } else if (st.kind === "push" || st.kind === "pop" || (st.kind === "call" && !fragmentExitSet.has(st.target))) {
            gprs.add("rsp");
            if (st.kind === "push") writesMem = true;
            if (st.kind === "pop") {
              const base = canonicalX64RegBase(st.dst.reg) ?? st.dst.reg;
              gprs.add(base);
            }
            if (st.kind === "call") {
              writesMem = true;
              for (const cs of ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]) gprs.add(cs);
              for (let v = 0; v < VEC_REG_LIST.length; v++) vecs.add(VEC_REG_LIST[v] as string);
            }
          } else if (st.kind === "havocReg") {
            const base = canonicalX64RegBase(st.place.reg);
            if (base !== null) gprs.add(base);
            const v = canonicalVecReg(st.place.reg);
            if (v !== null) vecs.add(v);
          } else if (st.kind === "divU64") {
            gprs.add("rax");
            gprs.add("rdx");
          } else if (st.kind === "mulWide" || st.kind === "divWide") {
            gprs.add("rax");
            if (st.width !== 8) gprs.add("rdx");
          } else if (st.kind === "repneScasb") {
            gprs.add("rdi");
            gprs.add("rcx");
          }
        }
      }
      return { gprs, vecs, writesMem };
    };
    const expandEntryTerm = (term: string, defs: readonly string[]): string | null => {
      const defMap = new Map<string, string>();
      for (let i = 0; i < defs.length; i++) {
        const d = defs[i] as string;
        if (!d.startsWith("(= ") || !d.endsWith(")")) continue;
        const sp = d.indexOf(" ", 3);
        if (sp < 0) continue;
        defMap.set(d.slice(3, sp), d.slice(sp + 1, d.length - 1));
      }
      let cur = term;
      for (let depth = 0; depth < 32; depth++) {
        let changed = false;
        let out = "";
        let i = 0;
        while (i < cur.length) {
          const ch = cur.charCodeAt(i);
          if ((ch >= 97 && ch <= 122) || (ch >= 65 && ch <= 90) || ch === 95) {
            let j = i + 1;
            while (j < cur.length) {
              const c2 = cur.charCodeAt(j);
              if ((c2 >= 97 && c2 <= 122) || (c2 >= 65 && c2 <= 90) || (c2 >= 48 && c2 <= 57) || c2 === 95) j++;
              else break;
            }
            const tok = cur.slice(i, j);
            const repl = defMap.get(tok);
            if (repl !== undefined) {
              out += repl;
              changed = true;
            } else {
              out += tok;
            }
            i = j;
          } else {
            out += cur.charAt(i);
            i++;
          }
          if (out.length > 8192) return null;
        }
        cur = out;
        if (!changed) break;
      }
      if (/\b(?:t_|tb_|tm_|tk_|ubv_|sl_|s0_mem)\w*/.test(cur)) return null;
      return cur;
    };
    const reachFrom = (start: number): Set<number> => {
      const seen = new Set<number>();
      if (!insnMap.has(start)) return seen;
      const q: number[] = [start];
      seen.add(start);
      while (q.length > 0) {
        const cur = q.pop() as number;
        const succs = cfgSucc.get(cur) ?? [];
        for (let k = 0; k < succs.length; k++) {
          const nxt = succs[k] as number;
          if (!seen.has(nxt)) {
            seen.add(nxt);
            q.push(nxt);
          }
        }
      }
      return seen;
    };
    const reachFromEntry = reachFrom(0);
    const canReachCache = new Map<number, Set<number>>();
    for (let h = 0; h < hints.invariants.length; h++) {
      const cutOff = (hints.invariants[h] as HintInvariant).offset;
      const canReachCut = new Set<number>();
      const rq: number[] = [];
      const directPreds = cfgPred.get(cutOff) ?? [];
      for (let k = 0; k < directPreds.length; k++) {
        const p = directPreds[k] as number;
        if (!canReachCut.has(p)) {
          canReachCut.add(p);
          rq.push(p);
        }
      }
      while (rq.length > 0) {
        const cur = rq.pop() as number;
        const preds = cfgPred.get(cur) ?? [];
        for (let k = 0; k < preds.length; k++) {
          const p = preds[k] as number;
          if (!canReachCut.has(p)) {
            canReachCut.add(p);
            rq.push(p);
          }
        }
      }
      canReachCache.set(cutOff, canReachCut);
      const entryNodes = new Set<number>();
      for (const node of reachFromEntry) {
        if (canReachCut.has(node)) entryNodes.add(node);
      }
      const written = collectWritten(entryNodes);
      const reachFromCut = reachFrom(cutOff);
      const loopNodes = new Set<number>();
      for (const node of reachFromCut) {
        if (canReachCut.has(node)) loopNodes.add(node);
      }
      const loopWritten = collectWritten(loopNodes);
      const framedGprs: string[] = [];
      for (let r = 0; r < REG64_LIST.length; r++) {
        const g = REG64_LIST[r] as string;
        if (g === "rsp" && !rspWritten) continue;
        if (!written.gprs.has(g)) framedGprs.push(g);
      }
      const vecList = effVecBits === 512 ? VEC_REG_LIST_32 : VEC_REG_LIST;
      const framedVecs: string[] = [];
      if (effVecBits !== 0) {
        for (let v = 0; v < vecList.length; v++) {
          const vr = vecList[v] as string;
          if (!written.vecs.has(vr)) framedVecs.push(vr);
        }
      }
      // Infer loop-invariant prologue constants for registers written before `cutOff` but not in `loopNodes`.
      // When other cutpoints can reach `cutOff` (e.g., `simd_loop -> scalar_tail`), exclude any register written
      // after an ancestor cutpoint and require agreement across all entry exits reaching `cutOff` or its ancestors.
      const postCutNodes = new Set<number>();
      const ancestorCuts = new Set<number>();
      for (let o = 0; o < hints.invariants.length; o++) {
        const otherCut = (hints.invariants[o] as HintInvariant).offset;
        if (otherCut === cutOff) continue;
        if (!canReachCut.has(otherCut)) continue;
        ancestorCuts.add(otherCut);
        const reachFromOther = reachFrom(otherCut);
        for (const node of reachFromOther) {
          if (canReachCut.has(node)) postCutNodes.add(node);
        }
      }
      const postCutWritten = collectWritten(postCutNodes);
      const entryExitsToCut: SymState[] = [];
      for (let e = 0; e < entryRun.exits.length; e++) {
        const ex = entryRun.exits[e] as SymState;
        if (ex.loc.kind === "at" && (ex.loc.offset === cutOff || ancestorCuts.has(ex.loc.offset))) {
          entryExitsToCut.push(ex);
        }
      }
      const constGprs: { reg: string; term: string }[] = [];
      const constVecs: { reg: string; term: string }[] = [];
      if (entryExitsToCut.length > 0) {
        for (let r = 0; r < REG64_LIST.length; r++) {
          const g = REG64_LIST[r] as string;
          if (!written.gprs.has(g) || loopWritten.gprs.has(g) || postCutWritten.gprs.has(g)) continue;
          let agreed: string | null = null;
          let okAll = true;
          for (let e = 0; e < entryExitsToCut.length; e++) {
            const ex = entryExitsToCut[e] as SymState;
            const raw = ex.regs.get(g);
            if (raw === undefined) { okAll = false; break; }
            const exp = expandEntryTerm(raw, ex.defs);
            if (exp === null) { okAll = false; break; }
            if (agreed === null) agreed = exp;
            else if (agreed !== exp) { okAll = false; break; }
          }
          if (okAll && agreed !== null) constGprs.push({ reg: g, term: agreed });
        }
        if (effVecBits !== 0) {
          for (let v = 0; v < vecList.length; v++) {
            const vr = vecList[v] as string;
            if (!written.vecs.has(vr) || loopWritten.vecs.has(vr) || postCutWritten.vecs.has(vr)) continue;
            let agreed: string | null = null;
            let okAll = true;
            for (let e = 0; e < entryExitsToCut.length; e++) {
              const ex = entryExitsToCut[e] as SymState;
              const raw = ex.vecs !== null ? ex.vecs.get(vr) : undefined;
              if (raw === undefined) { okAll = false; break; }
              const exp = expandEntryTerm(raw, ex.defs);
              if (exp === null) { okAll = false; break; }
              if (agreed === null) agreed = exp;
              else if (agreed !== exp) { okAll = false; break; }
            }
            if (okAll && agreed !== null) constVecs.push({ reg: vr, term: agreed });
          }
        }
      }
      autoFrameRegsByCutpoint.set(cutOff, {
        gprs: framedGprs,
        vecs: framedVecs,
        constGprs,
        constVecs,
        frameMem: !written.writesMem,
      });
    }
  }

  function lowerInv(inv: HintInvariant, curState: SymState, unrollGoals: boolean = false): LoweredExpr | null {
    const framed = autoFrameRegsByCutpoint.get(inv.offset);
    const ctx: LowerCtx = {
      ...ctxBase,
      curState,
      vars: new Map<string, string>(),
      exactMemUnchanged: framed !== undefined && framed.frameMem,
    };
    const invStride = inv.unroll !== undefined ? inv.unroll : hints !== null && hints.forallStride !== undefined ? hints.forallStride : null;
    const expr = unrollGoals && invStride !== null ? unrollForallGoals(inv.expr, invStride) : inv.expr;
    const base = lowerExprChecked(expr, ctx);
    if (base === null) return null;
    const hasFramed =
      framed !== undefined &&
      (framed.gprs.length > 0 || framed.vecs.length > 0 || framed.constGprs.length > 0 || framed.constVecs.length > 0 || framed.frameMem);
    if (!hasFramed && curState.safetyObligations.length === 0) {
      return base;
    }
    const extra: string[] = [base.term, ...curState.safetyObligations];
    if (hasFramed && framed !== undefined) {
      if (framed.frameMem && curState.mem !== entry.st.mem) {
        extra.push("(= " + curState.mem + " " + entry.st.mem + ")");
      }
      for (let i = 0; i < framed.gprs.length; i++) {
        const g = framed.gprs[i] as string;
        const curG = curState.regs.get(g);
        const entG = entry.st.regs.get(g);
        if (curG !== undefined && entG !== undefined && curG !== entG) {
          extra.push("(= " + curG + " " + entG + ")");
        }
      }
      for (let i = 0; i < framed.constGprs.length; i++) {
        const cg = framed.constGprs[i] as { reg: string; term: string };
        const curG = curState.regs.get(cg.reg);
        if (curG !== undefined && curG !== cg.term) {
          extra.push("(= " + curG + " " + cg.term + ")");
        }
      }
      if (curState.vecs !== null && entry.st.vecs !== null) {
        for (let i = 0; i < framed.vecs.length; i++) {
          const vr = framed.vecs[i] as string;
          const curV = curState.vecs.get(vr);
          const entV = entry.st.vecs.get(vr);
          if (curV !== undefined && entV !== undefined && curV !== entV) {
            extra.push("(= " + curV + " " + entV + ")");
          }
        }
        for (let i = 0; i < framed.constVecs.length; i++) {
          const cv = framed.constVecs[i] as { reg: string; term: string };
          const curV = curState.vecs.get(cv.reg);
          if (curV !== undefined && curV !== cv.term) {
            extra.push("(= " + curV + " " + cv.term + ")");
          }
        }
      }
    }
    return {
      term: extra.length === 1 ? (extra[0] as string) : "(and " + extra.join(" ") + ")",
      safe: base.safe,
    };
  }

  function lowerRank(inv: HintInvariant, curState: SymState): LoweredExpr | null {
    if (inv.ranking === null) return null;
    const ctx: LowerCtx = { ...ctxBase, curState, vars: new Map<string, string>() };
    return lowerExprChecked(inv.ranking, ctx);
  }

  // Emit Entry VCs: 0 -> {cutpoints, ret}
  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as SymState;
    let goal: string | null = null;
    let postClauses: string[] | null = null;
    let tag = "ret";
    if (ex.loc.kind === "returned") {
      postClauses = lowerPostClauses(ex);
      if (postClauses !== null) {
        goal = postClauses.length === 0 ? "true" : postClauses.length === 1 ? (postClauses[0] as string) : "(and " + postClauses.join(" ") + ")";
      }
    } else {
      const dstOff = ex.loc.offset;
      const inv = invByOffset.get(dstOff);
      if (inv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at 0x${dstOff.toString(16)}` };
      const invLowered = lowerInv(inv, ex, true);
      goal = invLowered === null ? null : andSafe([invLowered.safe, invLowered.term]);
      tag = "inv_" + dstOff.toString(16);
    }
    if (goal === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on entry_${String(i)}_${tag}` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower goal for entry_${String(i)}_${tag}` };
    }
    const prefixLines: string[] = [...baseHeader, ...ex.decls];
    for (let k = 0; k < preAsserts.length; k++) prefixLines.push("(assert " + (preAsserts[k] as string) + ")");
    for (let k = 0; k < foldAxioms.length; k++) prefixLines.push("(assert " + (foldAxioms[k] as string) + ")");
    for (let k = 0; k < ex.defs.length; k++) prefixLines.push("(assert " + (ex.defs[k] as string) + ")");
    for (let k = 0; k < ex.rodataLemmas.length; k++) prefixLines.push("(assert " + (ex.rodataLemmas[k] as string) + ")");
    for (let k = 0; k < ex.path.length; k++) prefixLines.push("(assert " + (ex.path[k] as string) + ")");
    const lines: string[] = [...prefixLines, "(assert (not " + goal + "))", "(check-sat)"];
    const entryHdr = [...baseHeader, ...ex.decls];
    const qfUnrolled = buildUnrolledFoldChainParts({
      headerDecls: entryHdr,
      preAsserts,
      foldInfos,
      preInv: null,
      defs: ex.defs,
      path: ex.path,
      goal,
      maxVcChars: MAX_VC_CHARS,
    });
    const qfFold = qfUnrolled === null ? buildFoldQfWeakeningLines(entryHdr, preAsserts, foldInfos, null, ex.defs, ex.path, goal) : null;
    const qfFoldFrame = qfUnrolled === null && qfFold === null ? buildFoldWithFrameAndPsadbwParts(entryHdr, preAsserts, foldInfos, null, ex.defs, ex.path, goal) : null;
    let qfParts: string[][] | null = qfUnrolled !== null ? qfUnrolled : qfFold !== null ? [qfFold] : qfFoldFrame;
    let exactConjunctSplit = false;
    if (qfParts === null && postClauses !== null && postClauses.length > 1) {
      let hasFrameForall = false;
      let hasFunctionalQuant = false;
      for (let c = 0; c < postClauses.length; c++) {
        const pc = postClauses[c] as string;
        if (pc.indexOf("(forall ((fa_") >= 0) hasFrameForall = true;
        if ((pc.indexOf("(forall ") >= 0 && pc.indexOf("(forall ((fa_") < 0) || pc.indexOf("(exists ") >= 0) {
          hasFunctionalQuant = true;
        }
      }
      if ((hasFrameForall || allowX64Fp) && !hasFunctionalQuant) {
        if (allowX64Fp && !hasFrameForall) {
          const projectedLines = postClauses.length * (prefixLines.length + 2);
          let prefixChars = 0;
          for (let k = 0; k < prefixLines.length; k++) prefixChars += (prefixLines[k] as string).length + 1;
          let clausesChars = 0;
          for (let k = 0; k < postClauses.length; k++) clausesChars += (postClauses[k] as string).length + 28;
          const projectedChars = postClauses.length * prefixChars + clausesChars;
          if (
            postClauses.length > MAX_SPLIT_PARTS ||
            projectedLines > MAX_SPLIT_TOTAL_LINES ||
            projectedChars > MAX_SPLIT_TOTAL_CHARS
          ) {
            return {
              ok: false,
              code: "prove-vc-budget",
              message: `x64 VC 'vc_entry_${String(i)}_${tag}' split query budget exceeded (${String(postClauses.length)} parts, ${String(projectedLines)} lines, ${String(projectedChars)} chars)`,
            };
          }
        }
        // Order fast non-return-address QF functional clauses first so counterexamples refute fast,
        // followed by stack/return-address clauses and quantified frame clauses.
        const fastParts: string[][] = [];
        const slowParts: string[][] = [];
        // For pure memory-preservation clauses (return-address bytes and quantified frame_outside),
        // omit spec `let_*` bindings and non-store value computations; store-address and pointer-bound
        // hypotheses suffice and are verified by Gate-0 reduction-check.
        const preservePrefix: string[] = [...baseHeader, ...ex.decls];
        for (let k = 0; k < preAsserts.length; k++) {
          const pa = preAsserts[k] as string;
          if (pa.indexOf("let_") < 0) preservePrefix.push("(assert " + pa + ")");
        }
        for (let k = 0; k < foldAxioms.length; k++) preservePrefix.push("(assert " + (foldAxioms[k] as string) + ")");
        for (let k = 0; k < ex.defs.length; k++) {
          const d = ex.defs[k] as string;
          if (d.indexOf("(store ") >= 0 || d.indexOf("(select ") < 0) {
            preservePrefix.push("(assert " + d + ")");
          }
        }
        for (let k = 0; k < ex.path.length; k++) preservePrefix.push("(assert " + (ex.path[k] as string) + ")");
        for (let c = 0; c < postClauses.length; c++) {
          const clause = postClauses[c] as string;
          if (clause.indexOf("(forall ((fa_") >= 0 || clause.indexOf("s0_rsp") >= 0) {
            slowParts.push([...preservePrefix, "(assert (not " + clause + "))", "(check-sat)"]);
          } else {
            fastParts.push([...prefixLines, "(assert (not " + clause + "))", "(check-sat)"]);
          }
        }
        qfParts = [...fastParts, ...slowParts];
        if (allowX64Fp) exactConjunctSplit = true;
      }
    }
    if (qfParts === null && foldInfos.length === 0) {
      qfParts = buildScalarQuantQfParts([...baseHeader, ...ex.decls], preAsserts, null, ex.defs, ex.path, goal, ptrBases);
    }
    const pushed = pushVc("vc_entry_" + String(i) + "_" + tag, "proof", lines, qfParts ?? undefined, exactConjunctSplit);
    if (!pushed.ok) return pushed;
  }
  const entryBoundsRes = emitMemBoundsVcsForExits("entry", [], null, entryRun.exits);
  if (!entryBoundsRes.ok) return entryBoundsRes;

  // Cutpoint / loop VCs: first symbolically execute all cutpoints to build the cutpoint CFG,
  // compute SCCs, and require strict ranking decrease on EVERY cyclic edge (including multi-cutpoint cycles).
  const cutpointArms: ProofPathArm[] = [];
  if (hints !== null && hints.invariants.length > 0) {
    type CutRun = {
      inv: HintInvariant;
      lpDecls: string[];
      preInv: string;
      preRank: LoweredExpr | null;
      exits: SymState[];
    };
    const cutRuns: CutRun[] = [];
    const cutNodes: number[] = [];
    const adj = new Map<number, Set<number>>();

    for (let h = 0; h < hints.invariants.length; h++) {
      const inv = hints.invariants[h] as HintInvariant;
      const lpExecBudget = { remaining: execTermBudgetLimit };
      const lp = freshState("sl_" + inv.offset.toString(16), inv.offset, nextSym, lpExecBudget, effVecBits, usesKmask);
      if (!rspWritten) lp.st.regs.set("rsp", "s0_rsp");
      if (!memWritten) lp.st.mem = "s0_mem";
      const preInvLowered = lowerInv(inv, lp.st);
      if (preInvLowered === null) {
        return termBudget.remaining < 0
          ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on invariant 0x${inv.offset.toString(16)}` }
          : { ok: false, code: "prove-lower-error", message: `cannot lower invariant at 0x${inv.offset.toString(16)}` };
      }
      const preRank = lowerRank(inv, lp.st);
      if (inv.ranking !== null && preRank === null) {
        return termBudget.remaining < 0
          ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on ranking 0x${inv.offset.toString(16)}` }
          : { ok: false, code: "prove-lower-error", message: `cannot lower ranking at 0x${inv.offset.toString(16)}` };
      }
      if (smtJtCtx !== null) {
        lp.st.codeVa = smtJtCtx.codeVa;
        lp.st.isPie = smtJtCtx.isPie;
      }
      if (roTableLemmas.length > 0) lp.st.roTableLemmas = roTableLemmas;
      lp.st.fpRoundingMode = activeFpRm;
      const lpRun = runAcyclic(insnMap, bytes.length, lp.st, stopOffsets, reqAlignByOffset, fragmentExitSet, calleeCtx, smtJtCtx, fpDecodedByOffset);
      if (!lpRun.ok) return lpRun;
      flushUsedByteFns();
      const lpPreRes = emitPreCallVcs(`vc_loop_${inv.offset.toString(16)}`, lp.decls, preInvLowered.term, lpRun.preCalls);
      if (!lpPreRes.ok) return lpPreRes;
      const targets = new Set<number>();
      for (let i = 0; i < lpRun.exits.length; i++) {
        const ex = lpRun.exits[i] as SymState;
        if (ex.loc.kind === "at") targets.add(ex.loc.offset);
        for (let ai = 0; ai < ex.exactArms.length; ai++) cutpointArms.push(ex.exactArms[ai]!);
        for (let ai = 0; ai < ex.approxArms.length; ai++) cutpointArms.push(ex.approxArms[ai]!);
      }
      for (let wi = 0; wi < lpRun.mergedBranchWitnesses.length; wi++) {
        const w = lpRun.mergedBranchWitnesses[wi] as X64MergedBranchWitness;
        for (let ai = 0; ai < w.arms.length; ai++) cutpointArms.push(w.arms[ai]!);
      }
      cutNodes.push(inv.offset);
      adj.set(inv.offset, targets);
      cutRuns.push({ inv, lpDecls: lp.decls, preInv: preInvLowered.term, preRank, exits: lpRun.exits });
    }

    const sccOf = computeCutpointSccs(cutNodes, adj);

    for (let h = 0; h < cutRuns.length; h++) {
      const cr = cutRuns[h] as CutRun;
      const inv = cr.inv;
      const srcScc = sccOf.get(inv.offset);
      for (let i = 0; i < cr.exits.length; i++) {
        termBudget.remaining = termBudgetLimit;
        const ex = cr.exits[i] as SymState;
        let goal: string | null = null;
        let tag = "ret";
        if (ex.loc.kind === "returned") {
          goal = lowerPost(ex);
        } else {
          const dstOff = ex.loc.offset;
          const dstInv = invByOffset.get(dstOff);
          if (dstInv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at 0x${dstOff.toString(16)}` };
          const postInvLowered = lowerInv(dstInv, ex, true);
          if (postInvLowered === null) {
            return termBudget.remaining < 0
              ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on invariant 0x${dstOff.toString(16)}` }
              : { ok: false, code: "prove-lower-error", message: `cannot lower invariant at 0x${dstOff.toString(16)}` };
          }
          const postInv = andSafe([postInvLowered.safe, postInvLowered.term]);
          // Every edge lying on ANY cycle in the cutpoint graph (self-loop or multi-cutpoint SCC)
          // MUST strictly decrease a well-founded unsigned 64-bit termination ranking measure.
          const isCyclicEdge = dstOff === inv.offset || (srcScc !== undefined && sccOf.get(dstOff) === srcScc);
          if (isCyclicEdge) {
            const postRank = lowerRank(dstInv, ex);
            if (cr.preRank === null || postRank === null) {
              return {
                ok: false,
                code: "prove-missing-ranking",
                message: `cyclic cutpoint edge 0x${inv.offset.toString(16)} -> 0x${dstOff.toString(16)} requires termination ranking measures on both cutpoints in proof.json`,
              };
            }
            goal = andSafe([cr.preRank.safe, postRank.safe, postInv, "(bvult " + postRank.term + " " + cr.preRank.term + ")"]);
          } else {
            goal = postInv;
          }
          tag = "inv_" + dstOff.toString(16);
        }
        if (goal === null) {
          return termBudget.remaining < 0
            ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on loop 0x${inv.offset.toString(16)}` }
            : { ok: false, code: "prove-lower-error", message: `cannot lower goal for loop 0x${inv.offset.toString(16)}` };
        }
        const lines: string[] = [...baseHeader, ...cr.lpDecls, ...ex.decls];
        for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
        lines.push("(assert " + cr.preInv + ")");
        for (let k = 0; k < ex.defs.length; k++) lines.push("(assert " + (ex.defs[k] as string) + ")");
        for (let k = 0; k < ex.rodataLemmas.length; k++) lines.push("(assert " + (ex.rodataLemmas[k] as string) + ")");
        for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
        lines.push("(assert (not " + goal + "))");
        lines.push("(check-sat)");
        const loopHdr = [...baseHeader, ...cr.lpDecls, ...ex.decls];
        const qfPopcnt = buildPopcntFoldChainedParts(loopHdr, preAsserts, foldInfos, cr.preInv, ex.defs, ex.path, goal);
        const qfFoldFrame =
          qfPopcnt === null
            ? buildFoldWithFrameAndPsadbwParts(loopHdr, preAsserts, foldInfos, cr.preInv, ex.defs, ex.path, goal)
            : null;
        const qfUnrolled =
          qfPopcnt === null && qfFoldFrame === null
            ? buildUnrolledFoldChainParts({
                headerDecls: loopHdr,
                preAsserts,
                foldInfos,
                preInv: cr.preInv,
                defs: ex.defs,
                path: ex.path,
                goal,
                hintUnroll: inv.unroll ?? null,
                maxVcChars: MAX_VC_CHARS,
              })
            : null;
        const qfFold =
          qfPopcnt === null && qfFoldFrame === null && qfUnrolled === null
            ? buildFoldQfWeakeningLines(loopHdr, preAsserts, foldInfos, cr.preInv, ex.defs, ex.path, goal)
            : null;
        const qfParts =
          qfPopcnt !== null
            ? qfPopcnt
            : qfFoldFrame !== null
              ? qfFoldFrame
              : qfUnrolled !== null
                ? qfUnrolled
                : qfFold !== null
                  ? [qfFold]
                  : foldInfos.length === 0
                    ? buildScalarQuantQfParts(loopHdr, preAsserts, cr.preInv, ex.defs, ex.path, goal, ptrBases)
                    : null;
        const pushed = pushVc("vc_loop_" + inv.offset.toString(16) + "_" + String(i) + "_" + tag, "proof", lines, qfParts ?? undefined);
        if (!pushed.ok) return pushed;
      }
      const loopBoundsRes = emitMemBoundsVcsForExits("loop_" + inv.offset.toString(16), cr.lpDecls, cr.preInv, cr.exits);
      if (!loopBoundsRes.ok) return loopBoundsRes;
    }
  }

  // Build sound entry-witness path coverage plan from exact entry symbolic paths.
  const allBranchArms: ProofPathArm[] = [];
  for (let i = 0; i < decoded.insns.length; i++) {
    const ins = decoded.insns[i] as DecodedInsn;
    if (ins.branchKind === "jcc") {
      const fall = ins.offset + ins.length;
      if (ins.branchTarget !== null && ins.branchTarget === fall) {
        allBranchArms.push({ image_offset: ins.offset, arm: 0 });
      } else {
        allBranchArms.push({ image_offset: ins.offset, arm: 0 });
        allBranchArms.push({ image_offset: ins.offset, arm: 1 });
      }
    }
  }
  let fixedWitnessChars = "(check-sat)\n".length;
  for (let k = 0; k < baseHeader.length; k++) fixedWitnessChars += (baseHeader[k] as string).length + 1;
  for (let k = 0; k < preAsserts.length; k++) fixedWitnessChars += (preAsserts[k] as string).length + 10;
  for (let k = 0; k < foldNonVacuityAxioms.length; k++) {
    fixedWitnessChars += (foldNonVacuityAxioms[k] as string).length + 10;
  }

  const buildX64EntryWitnessQuery = (
    decls: readonly string[],
    defs: readonly string[],
    path: readonly string[],
    rodataLemmas: readonly string[] = [],
  ): { ok: true; smt2: string | null } | { ok: false; code: string; message: string } => {
    if (path.length === 0) return { ok: true, smt2: null };
    let queryChars = fixedWitnessChars;
    for (let k = 0; k < decls.length; k++) queryChars += (decls[k] as string).length + 1;
    for (let k = 0; k < defs.length; k++) queryChars += (defs[k] as string).length + 10;
    for (let k = 0; k < rodataLemmas.length; k++) queryChars += (rodataLemmas[k] as string).length + 10;
    for (let k = 0; k < path.length; k++) queryChars += (path[k] as string).length + 10;
    if (queryChars > MAX_VC_CHARS) return { ok: true, smt2: null };
    if (totalSmtChars + queryChars > MAX_TOTAL_SMT_CHARS) {
      return {
        ok: false,
        code: "prove-term-budget",
        message: `SMT-LIB2 output (including entry-witness coverage queries) exceeded size budget of ${String(MAX_TOTAL_SMT_CHARS)}`,
      };
    }
    totalSmtChars += queryChars;
    const lines: string[] = [...baseHeader, ...decls];
    for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
    for (let k = 0; k < foldNonVacuityAxioms.length; k++) {
      lines.push("(assert " + (foldNonVacuityAxioms[k] as string) + ")");
    }
    for (let k = 0; k < defs.length; k++) lines.push("(assert " + (defs[k] as string) + ")");
    for (let k = 0; k < rodataLemmas.length; k++) lines.push("(assert " + (rodataLemmas[k] as string) + ")");
    for (let k = 0; k < path.length; k++) lines.push("(assert " + (path[k] as string) + ")");
    lines.push("(check-sat)");
    const smt2 = lines.join("\n") + "\n";
    return { ok: true, smt2 };
  };
  const entryPaths: EntryWitnessPathRecord[] = [];
  const armPrefixQueries: EntryWitnessArmQuery[] = [];
  const seenPrefixKeys = new Set<string>();
  const mayReachViaCutpointOrApprox: ProofPathArm[] = cutpointArms.slice();
  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as SymState;
    for (let ai = 0; ai < ex.approxArms.length; ai++) {
      mayReachViaCutpointOrApprox.push(ex.approxArms[ai]!);
    }
    const snap = ex.exactSnapshot;
    const eDecls = snap !== null ? ex.decls.slice(0, snap.declCount) : ex.decls;
    const eDefs = snap !== null ? ex.defs.slice(0, snap.defCount) : ex.defs;
    const ePath = snap !== null ? ex.path.slice(0, snap.pathLen) : ex.path;
    const qRes = buildX64EntryWitnessQuery(eDecls, eDefs, ePath, ex.rodataLemmas);
    if (!qRes.ok) return qRes;
    const smt2 = qRes.smt2;
    if (ePath.length > 0 && smt2 === null) {
      // Oversized path query: fail closed on this path (mark its arms unknown, never credit it).
      for (let ai = 0; ai < ex.exactArms.length; ai++) {
        mayReachViaCutpointOrApprox.push(ex.exactArms[ai]!);
      }
      continue;
    }
    entryPaths.push({
      insns: ex.exactInsns,
      arms: ex.exactArms,
      smt2,
      truncatedByApprox: snap !== null,
    });
    for (let pi = 0; pi < ex.exactArmPrefixes.length; pi++) {
      const ap = ex.exactArmPrefixes[pi]!;
      const pqRes = buildX64EntryWitnessQuery(
        ex.decls.slice(0, ap.declCount),
        ex.defs.slice(0, ap.defCount),
        ap.pathSnapshot,
        ex.rodataLemmas,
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
    const w = entryRun.mergedBranchWitnesses[wi] as X64MergedBranchWitness;
    const qRes = buildX64EntryWitnessQuery(w.decls, w.defs, w.path, w.rodataLemmas);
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
  const pathCoveragePlan: EntryWitnessPlan | null = preHasFpNanApprox
    ? null
    : {
        offsetsAreAbsolute: false,
        unconditionalInsns: entryRun.unconditionalInsns,
        entryPaths,
        selectArmQueries: [],
        armPrefixQueries,
        allBranchArms,
        mayReachViaCutpointOrApprox,
      };

  // Deterministic vc_set_sha256 binding every VC name and exact SMT-LIB2 body
  const setHash = createHash("sha256");
  for (let i = 0; i < vcs.length; i++) {
    const v = vcs[i] as SmtVc;
    setHash.update(v.name + "\n" + v.smt2 + "\n---\n");
  }

  return {
    ok: true,
    vcs,
    vcSetSha256: "sha256:" + setHash.digest("hex"),
    codeSha256: sha256Bytes(bytes),
    insnCount: decoded.insns.length,
    lowering: "x64-ir-v1",
    irSchema: IR_X64_SCHEMA,
    pathCoveragePlan,
  };
}

export type X64DiffConcreteState = {
  /** 16 GPRs in `REG64_LIST` order (`rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8..r15`). */
  regs: ReadonlyMap<string, U64Word>;
  /** 16 × 256-bit YMM registers (`128` u32 LE words). */
  ymm: Uint32Array;
  /** Optional 32 × 512-bit ZMM registers (`512` u32 LE words); activates 512-bit AVX-512 diff check. */
  zmm?: Uint32Array;
  /** Optional 8 × 64-bit AVX-512 opmask registers (`k0`..`k7`). */
  k?: readonly U64Word[];
  cf: boolean;
  zf: boolean;
  sf: boolean;
  of: boolean;
  /** Scratch memory window bytes mapped at `memBase`. */
  mem: Uint8Array;
  memBase: U64Word;
};

export type CalleeExpectedInputBinding = {
  calleeParam: string;
  expectedReg: string;
  expectedMinusReg?: string | null;
};

/**
 * Collect every architectural register (GPR, SIMD xmm/ymm/zmm, opmask k0..k7) that reachable
 * instructions in `bytes` may write, failing closed if reachable decoding fails.
 */
export function collectCalleeClobberRegs(
  bytes: readonly number[],
): { ok: true; clobbers: string[] } | { ok: false; message: string } {
  const dec = decodeReachableX64(bytes);
  if (!dec.ok) return { ok: false, message: dec.message };
  const clobberSet = new Set<string>();
  for (let i = 0; i < dec.insns.length; i++) {
    const ins = dec.insns[i] as DecodedInsn;
    if (ins.segPrefix !== undefined) {
      return {
        ok: false,
        message: `segment-prefixed instruction (${ins.segPrefix}: ${ins.opName}) at offset 0x${ins.offset.toString(16)} is not modeled`,
      };
    }
    for (let j = 0; j < ins.writesRegs.length; j++) {
      const w = ins.writesRegs[j] as string;
      if (w !== "rsp") clobberSet.add(w);
    }
  }
  return { ok: true, clobbers: Array.from(clobberSet) };
}

/**
 * Emit SMT VCs proving that:
 *  (1) the callee's own proved `ensures` entails the summary `claimedCalleeEnsures`, and
 *  (2) the caller's preconditions + call-site `callSiteRequires` entail every `calleeSpec.requires`
 *      and callee scalar parameter `min`/`max` bound.
 */
export function emitCalleeSummaryEntailmentVcs(
  calleeSpec: RoutineSpec,
  calleeHints: ProofHints | null,
  callerSpec: RoutineSpec,
  callerHints: ProofHints | null,
  expectedCalleeInputBindings: readonly CalleeExpectedInputBinding[],
  claimedCalleeEnsures: readonly SpecExpr[],
  callSiteRequires: readonly SpecExpr[],
): { ok: true; vcs: SmtVc[] } | { ok: false; code: string; message: string } {
  const cBindings = buildBindings(calleeSpec, calleeHints);
  if (!cBindings.ok) return cBindings;
  const rBindings = buildBindings(callerSpec, callerHints);
  if (!rBindings.ok) return rBindings;
  for (let i = 0; i < expectedCalleeInputBindings.length; i++) {
    const eb = expectedCalleeInputBindings[i] as CalleeExpectedInputBinding;
    const actualReg = cBindings.paramBindings.get(eb.calleeParam);
    if (actualReg === undefined) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: `callee parameter '${eb.calleeParam}' is not bound to a register (expected '${eb.expectedReg}')`,
      };
    }
    if (actualReg !== eb.expectedReg) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: `callee parameter '${eb.calleeParam}' is bound to '${actualReg}', not caller-assumed '${eb.expectedReg}'`,
      };
    }
    const actualMinus = cBindings.paramDelta.get(eb.calleeParam) ?? null;
    const expectedMinus = eb.expectedMinusReg ?? null;
    if (actualMinus !== expectedMinus) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: `callee parameter '${eb.calleeParam}' minus_reg binding is '${String(actualMinus)}', not caller-assumed '${String(expectedMinus)}'`,
      };
    }
  }
  const readBoundParamTerm = (
    st: SymState,
    paramBindings: Map<string, string>,
    paramDelta: Map<string, string>,
    paramName: string,
  ): string | null => {
    const rn = paramBindings.get(paramName);
    if (rn === undefined) return null;
    const t = readReg(st, rn);
    if (t === null) return null;
    const minus = paramDelta.get(paramName);
    if (minus !== undefined) {
      const mt = readReg(st, minus);
      if (mt === null) return null;
      return "(bvsub " + t + " " + mt + ")";
    }
    return t;
  };
  const nextSym = { n: 0 };
  const termBudget = { remaining: MAX_TERM_CHARS };
  const cEntry = freshState("ce0", 0, nextSym, termBudget, 0, false);
  const cPost = freshState("ce1", 0, nextSym, termBudget, 0, false);
  const cParamTerms = new Map<string, string>();
  for (let i = 0; i < calleeSpec.params.length; i++) {
    const p = calleeSpec.params[i] as SpecParam;
    const t = readBoundParamTerm(cEntry.st, cBindings.paramBindings, cBindings.paramDelta, p.name);
    if (t === null) return { ok: false, code: "prove-callee-summary-unentailed", message: `callee param '${p.name}' invalid or unbound` };
    cParamTerms.set(p.name, t);
  }
  const cFoldNames = new Map<string, string>();
  const cHeader: string[] = ["(set-option :produce-models false)", ...cEntry.decls, ...cPost.decls];
  for (let i = 0; i < calleeSpec.folds.length; i++) {
    const f = calleeSpec.folds[i] as SpecFold;
    const fnName = "cfold_" + String(i);
    cFoldNames.set(f.name, fnName);
    cHeader.push("(declare-fun " + fnName + " ((_ BitVec 64)) " + smtSortOf(f.sort) + ")");
  }
  const cCtxPre: LowerCtx = {
    spec: calleeSpec,
    entryState: cEntry.st,
    curState: cEntry.st,
    paramBindings: cBindings.paramBindings,
    paramTerms: cParamTerms,
    paramDelta: cBindings.paramDelta,
    retBindings: cBindings.retBindings,
    retDelta: cBindings.retDelta,
    retExprs: cBindings.retExprs,
    letTerms: new Map<string, string>(),
    vars: new Map<string, string>(),
    accTerm: null,
    elemTerm: null,
    elem2Term: null,
    accSort: null,
    elemSort: null,
    foldFnNames: cFoldNames,
    nextQuantId: { n: 0 },
    termBudget,
  };
  const cCtxPost: LowerCtx = { ...cCtxPre, curState: cPost.st, vars: new Map<string, string>() };
  const cPreVars = new Map<string, string>();
  for (const [rName, rVal] of cEntry.st.regs) {
    cPreVars.set("__pre_" + rName, rVal);
  }
  const cCtxClaim: LowerCtx = { ...cCtxPre, curState: cPost.st, vars: cPreVars };
  const cPreLines: string[] = [];
  for (let i = 0; i < calleeSpec.requires.length; i++) {
    const rq = lowerExprChecked(calleeSpec.requires[i] as SpecExpr, cCtxPre);
    if (rq === null) return { ok: false, code: "prove-callee-summary-unentailed", message: "cannot lower callee requires" };
    cPreLines.push("(assert " + rq.term + ")");
  }
  const cEnsLines: string[] = [];
  for (let i = 0; i < calleeSpec.ensures.length; i++) {
    const en = lowerExprChecked(calleeSpec.ensures[i] as SpecExpr, cCtxPost);
    if (en === null) return { ok: false, code: "prove-callee-summary-unentailed", message: "cannot lower callee ensures" };
    cEnsLines.push("(assert " + en.term + ")");
  }
  const claimedParts: string[] = [];
  for (let i = 0; i < claimedCalleeEnsures.length; i++) {
    const cl = lowerExprChecked(claimedCalleeEnsures[i] as SpecExpr, cCtxClaim);
    if (cl === null) return { ok: false, code: "prove-callee-summary-unentailed", message: "cannot lower claimed callee summary ensures" };
    claimedParts.push(cl.term);
  }
  if (claimedParts.length === 0) {
    return { ok: false, code: "prove-callee-summary-unentailed", message: "claimed callee summary ensures is empty" };
  }
  const claimedGoal = claimedParts.length === 1 ? (claimedParts[0] as string) : "(and " + claimedParts.join(" ") + ")";
  const vcEns = makeVc("vc_callee_entails_ensures", "proof", [
    ...cHeader,
    ...cPreLines,
    ...cEnsLines,
    "(assert (not " + claimedGoal + "))",
    "(check-sat)",
  ]);
  if (vcEns === null) return { ok: false, code: "prove-term-budget", message: "callee entailment VC exceeded size budget" };

  const vcs: SmtVc[] = [vcEns];
  const hasCalleeScalarBounds = calleeSpec.params.some((p) => p.kind === "int" && (p.min !== null || p.max !== null));
  if (calleeSpec.requires.length > 0 || hasCalleeScalarBounds) {
    const rEntry = freshState("rc0", 0, nextSym, termBudget, 0, false);
    const rCall = freshState("rc1", 0, nextSym, termBudget, 0, false);
    const rParamTerms = new Map<string, string>();
    for (let i = 0; i < callerSpec.params.length; i++) {
      const p = callerSpec.params[i] as SpecParam;
      const t = readBoundParamTerm(rEntry.st, rBindings.paramBindings, rBindings.paramDelta, p.name);
      if (t === null) return { ok: false, code: "prove-callee-requires-unentailed", message: `caller param '${p.name}' invalid or unbound` };
      rParamTerms.set(p.name, t);
    }
    const rHeader: string[] = ["(set-option :produce-models false)", ...rEntry.decls, ...rCall.decls];
    const rFoldNames = new Map<string, string>();
    for (let i = 0; i < callerSpec.folds.length; i++) {
      const f = callerSpec.folds[i] as SpecFold;
      const fnName = "rfold_" + String(i);
      rFoldNames.set(f.name, fnName);
      rHeader.push("(declare-fun " + fnName + " ((_ BitVec 64)) " + smtSortOf(f.sort) + ")");
    }
    const rCtxPre: LowerCtx = {
      spec: callerSpec,
      entryState: rEntry.st,
      curState: rEntry.st,
      paramBindings: rBindings.paramBindings,
      paramTerms: rParamTerms,
      paramDelta: rBindings.paramDelta,
      retBindings: rBindings.retBindings,
      retDelta: rBindings.retDelta,
      retExprs: rBindings.retExprs,
      letTerms: new Map<string, string>(),
      vars: new Map<string, string>(),
      accTerm: null,
      elemTerm: null,
      elem2Term: null,
      accSort: null,
      elemSort: null,
      foldFnNames: rFoldNames,
      nextQuantId: { n: 0 },
      termBudget,
    };
    const rCtxCall: LowerCtx = { ...rCtxPre, curState: rCall.st, vars: new Map<string, string>() };
    const hypLines: string[] = [];
    for (let i = 0; i < callerSpec.params.length; i++) {
      const p = callerSpec.params[i] as SpecParam;
      const pt = rParamTerms.get(p.name);
      if (pt === undefined) continue;
      if (p.kind === "int") {
        if (p.min !== null) hypLines.push("(assert (bvuge " + pt + " " + u65ToSmt(p.min, p.sort) + "))");
        if (p.max !== null) hypLines.push("(assert (bvule " + pt + " " + u65ToSmt(p.max, p.sort) + "))");
        continue;
      }
      if (p.kind !== "ptr") continue;
      if (!p.nullable) hypLines.push("(assert (not (= " + pt + " " + bv64Int(0) + ")))");
      if (p.spanParam !== null) {
        const sp = rParamTerms.get(p.spanParam);
        if (sp !== undefined) hypLines.push("(assert (bvuge (bvadd " + pt + " " + sp + ") " + pt + "))");
      } else if (p.fixedSpan !== null) {
        hypLines.push("(assert (bvuge (bvadd " + pt + " " + bv64Int(p.fixedSpan) + ") " + pt + "))");
      }
    }
    for (let i = 0; i < callerSpec.requires.length; i++) {
      const rq = lowerExprChecked(callerSpec.requires[i] as SpecExpr, rCtxPre);
      if (rq === null) return { ok: false, code: "prove-callee-requires-unentailed", message: "cannot lower caller requires" };
      hypLines.push("(assert " + rq.term + ")");
    }
    for (let i = 0; i < callSiteRequires.length; i++) {
      const rq = lowerExprChecked(callSiteRequires[i] as SpecExpr, rCtxCall);
      if (rq === null) return { ok: false, code: "prove-callee-requires-unentailed", message: "cannot lower callSite requires" };
      hypLines.push("(assert " + rq.term + ")");
    }
    const cAtCallParamTerms = new Map<string, string>();
    for (let i = 0; i < calleeSpec.params.length; i++) {
      const p = calleeSpec.params[i] as SpecParam;
      const t = readBoundParamTerm(rCall.st, cBindings.paramBindings, cBindings.paramDelta, p.name);
      if (t === null) return { ok: false, code: "prove-callee-requires-unentailed", message: `callee param '${p.name}' invalid or unbound` };
      cAtCallParamTerms.set(p.name, t);
    }
    const cAtCallCtx: LowerCtx = {
      spec: calleeSpec,
      entryState: rCall.st,
      curState: rCall.st,
      paramBindings: cBindings.paramBindings,
      paramTerms: cAtCallParamTerms,
      paramDelta: cBindings.paramDelta,
      retBindings: cBindings.retBindings,
      retDelta: cBindings.retDelta,
      retExprs: cBindings.retExprs,
      letTerms: new Map<string, string>(),
      vars: new Map<string, string>(),
      accTerm: null,
      elemTerm: null,
      elem2Term: null,
      accSort: null,
      elemSort: null,
      foldFnNames: rFoldNames,
      nextQuantId: { n: 0 },
      termBudget,
    };
    const reqGoals: string[] = [];
    for (let i = 0; i < calleeSpec.params.length; i++) {
      const p = calleeSpec.params[i] as SpecParam;
      if (p.kind !== "int") continue;
      const pt = cAtCallParamTerms.get(p.name);
      if (pt === undefined) return { ok: false, code: "prove-callee-requires-unentailed", message: `callee param '${p.name}' unbound` };
      if (p.min !== null) reqGoals.push("(bvuge " + pt + " " + u65ToSmt(p.min, p.sort) + ")");
      if (p.max !== null) reqGoals.push("(bvule " + pt + " " + u65ToSmt(p.max, p.sort) + ")");
    }
    for (let i = 0; i < calleeSpec.requires.length; i++) {
      const g = lowerExprChecked(calleeSpec.requires[i] as SpecExpr, cAtCallCtx);
      if (g === null) return { ok: false, code: "prove-callee-requires-unentailed", message: "cannot lower callee requires at call site" };
      reqGoals.push(g.term);
    }
    const reqGoal = reqGoals.length === 1 ? (reqGoals[0] as string) : "(and " + reqGoals.join(" ") + ")";
    const vcReq = makeVc("vc_callee_requires_entailed", "proof", [
      ...rHeader,
      ...hypLines,
      "(assert (not " + reqGoal + "))",
      "(check-sat)",
    ]);
    if (vcReq === null) return { ok: false, code: "prove-term-budget", message: "callee requires entailment VC exceeded size budget" };
    vcs.push(vcReq);
  }
  return { ok: true, vcs };
}

export type X64DiffCheckResult =
  | {
      ok: true;
      /** Query 1 (must be SAT): concrete pre-state + symbolic step is feasible. */
      feasibleSmt2: string;
      /** Query 2 (must be UNSAT): no mismatch across any defined GPR/flag/YMM/ZMM/K/memory output. */
      mismatchSmt2: string;
      /** Optional havoc witness queries for `bsf`/`bsr` zero-source dst (both must be SAT). */
      havocWitnessZeroSmt2?: string;
      havocWitnessOneSmt2?: string;
    }
  | { ok: false; code: string; message: string };

function ymmWordsToHex256(ymm: Uint32Array, regIdx: number): string {
  const base = regIdx * 8;
  let hex = "";
  for (let w = 7; w >= 0; w--) {
    hex += (ymm[base + w]! >>> 0).toString(16).padStart(8, "0");
  }
  return "#x" + hex;
}

function zmmWordsToHex512(zmm: Uint32Array, regIdx: number): string {
  const base = regIdx * 16;
  let hex = "";
  for (let w = 15; w >= 0; w--) {
    hex += (zmm[base + w]! >>> 0).toString(16).padStart(8, "0");
  }
  return "#x" + hex;
}

/**
 * Two-phase 256/512-bit SMT-LIB2 differential checker for a single x86-64 instruction (`stepIrInsn`).
 */
export function emitX64DiffCheckSmt2(
  bytes: readonly number[],
  pre: X64DiffConcreteState,
  post: X64DiffConcreteState,
  opts: {
    checkFlags?: { cf: boolean; zf: boolean; sf: boolean; of: boolean };
    maskUndefDstReg?: string | null;
  } = {},
): X64DiffCheckResult {
  const decoded = decodeLeaf(bytes);
  if (!decoded.ok || decoded.insns.length !== 1) {
    return {
      ok: false,
      code: "diff-decode-failed",
      message: decoded.ok ? `expected 1 instruction, got ${String(decoded.insns.length)}` : decoded.message,
    };
  }
  const liftedRes = liftAndCheckX64(decoded.insns);
  if (!liftedRes.ok) {
    return { ok: false, code: "diff-lift-failed", message: liftedRes.mismatches.join("; ") };
  }
  const lifted = liftedRes.lifted[0] as LiftedInsn;
  const di = decoded.insns[0]!;
  if (di.segPrefix !== undefined) {
    return {
      ok: false,
      code: "prove-unmodeled-insn",
      message: `segment-prefixed instruction (${di.segPrefix}: ${di.opName}) is not modeled`,
    };
  }
  const isAvx512 =
    pre.zmm !== undefined ||
    pre.k !== undefined ||
    di.opClass.startsWith("evex_") ||
    di.opClass === "kmask" ||
    di.opWidth === 512 ||
    di.srcWidth === 512;
  const diffVecBits: 256 | 512 = isAvx512 ? 512 : 256;
  const nextSym = { n: 0 };
  const termBudget = { remaining: MAX_TERM_CHARS_VEC };
  const entry = freshState("s0", 0, nextSym, termBudget, diffVecBits, isAvx512);
  const stepped = stepIrInsn(entry.st, lifted, bytes.length);
  if (!stepped.ok) {
    return { ok: false, code: stepped.code, message: stepped.message };
  }
  const postState = stepped.next[0];
  if (postState === undefined) {
    return { ok: false, code: "diff-no-exit", message: "symbolic step produced no exit state" };
  }

  const common: string[] = [
    "(set-logic QF_ABV)",
    "(set-option :produce-models false)",
    ...entry.decls,
    ...postState.decls,
  ];
  for (let i = 0; i < REG64_LIST.length; i++) {
    const r = REG64_LIST[i] as string;
    const w = pre.regs.get(r) ?? { lo: 0, hi: 0 };
    common.push("(assert (= " + (entry.st.regs.get(r) as string) + " " + u64ToBvLit(w, 64) + "))");
  }
  if (entry.st.vecs !== null) {
    if (diffVecBits === 512) {
      const preZmm = pre.zmm ?? new Uint32Array(512);
      for (let i = 0; i < 32; i++) {
        const vr = VEC_REG_LIST_32[i] as string;
        common.push("(assert (= " + (entry.st.vecs.get(vr) as string) + " " + zmmWordsToHex512(preZmm, i) + "))");
      }
    } else {
      for (let i = 0; i < 16; i++) {
        const vr = VEC_REG_LIST[i] as string;
        common.push("(assert (= " + (entry.st.vecs.get(vr) as string) + " " + ymmWordsToHex256(pre.ymm, i) + "))");
      }
    }
  }
  if (entry.st.kregs !== null) {
    for (let i = 0; i < 8; i++) {
      const kw = pre.k !== undefined && i < pre.k.length ? (pre.k[i] as U64Word) : { lo: 0, hi: 0 };
      common.push("(assert (= " + (entry.st.kregs[i] as string) + " " + u64ToBvLit(kw, 64) + "))");
    }
  }
  common.push("(assert (= " + entry.st.cf + " " + (pre.cf ? "true" : "false") + "))");
  common.push("(assert (= " + entry.st.zf + " " + (pre.zf ? "true" : "false") + "))");
  common.push("(assert (= " + entry.st.sf + " " + (pre.sf ? "true" : "false") + "))");
  common.push("(assert (= " + entry.st.of + " " + (pre.of ? "true" : "false") + "))");
  const baseAddr = u64ToBvLit(pre.memBase, 64);
  for (let i = 0; i < pre.mem.length; i++) {
    const a = i === 0 ? baseAddr : "(bvadd " + baseAddr + " " + bv64Int(i) + ")";
    common.push("(assert (= (select " + entry.st.mem + " " + a + ") " + bvLit(pre.mem[i] as number, 8) + "))");
  }
  for (let i = 0; i < postState.defs.length; i++) {
    common.push("(assert " + (postState.defs[i] as string) + ")");
  }
  for (let i = 0; i < postState.path.length; i++) {
    common.push("(assert " + (postState.path[i] as string) + ")");
  }

  // Query 1: feasibility (must be SAT)
  const feasibleSmt2 = [...common, "(check-sat)"].join("\n") + "\n";

  // Query 2: post-state equality across every defined output (negated, must be UNSAT)
  const eqs: string[] = [];
  const skipDst = opts.maskUndefDstReg ?? null;
  for (let i = 0; i < REG64_LIST.length; i++) {
    const r = REG64_LIST[i] as string;
    if (skipDst !== null && r === skipDst) continue;
    const w = post.regs.get(r) ?? { lo: 0, hi: 0 };
    eqs.push("(= " + (postState.regs.get(r) as string) + " " + u64ToBvLit(w, 64) + ")");
  }
  if (postState.vecs !== null) {
    if (diffVecBits === 512) {
      const postZmm = post.zmm ?? new Uint32Array(512);
      for (let i = 0; i < 32; i++) {
        const vr = VEC_REG_LIST_32[i] as string;
        eqs.push("(= " + (postState.vecs.get(vr) as string) + " " + zmmWordsToHex512(postZmm, i) + ")");
      }
    } else {
      for (let i = 0; i < 16; i++) {
        const vr = VEC_REG_LIST[i] as string;
        eqs.push("(= " + (postState.vecs.get(vr) as string) + " " + ymmWordsToHex256(post.ymm, i) + ")");
      }
    }
  }
  if (postState.kregs !== null) {
    for (let i = 0; i < 8; i++) {
      const kw = post.k !== undefined && i < post.k.length ? (post.k[i] as U64Word) : { lo: 0, hi: 0 };
      eqs.push("(= " + (postState.kregs[i] as string) + " " + u64ToBvLit(kw, 64) + ")");
    }
  }
  const cfCheck = opts.checkFlags ?? { cf: true, zf: true, sf: true, of: true };
  if (cfCheck.cf) eqs.push("(= " + postState.cf + " " + (post.cf ? "true" : "false") + ")");
  if (cfCheck.zf) eqs.push("(= " + postState.zf + " " + (post.zf ? "true" : "false") + ")");
  if (cfCheck.sf) eqs.push("(= " + postState.sf + " " + (post.sf ? "true" : "false") + ")");
  if (cfCheck.of) eqs.push("(= " + postState.of + " " + (post.of ? "true" : "false") + ")");
  for (let i = 0; i < post.mem.length; i++) {
    const a = i === 0 ? baseAddr : "(bvadd " + baseAddr + " " + bv64Int(i) + ")";
    eqs.push("(= (select " + postState.mem + " " + a + ") " + bvLit(post.mem[i] as number, 8) + ")");
  }
  const conj = eqs.length === 1 ? (eqs[0] as string) : "(and " + eqs.join(" ") + ")";
  const mismatchSmt2 = [...common, "(assert (not " + conj + "))", "(check-sat)"].join("\n") + "\n";

  const res: X64DiffCheckResult = { ok: true, feasibleSmt2, mismatchSmt2 };
  if (skipDst !== null) {
    const dstTerm = postState.regs.get(skipDst);
    if (dstTerm !== undefined) {
      res.havocWitnessZeroSmt2 = [...common, "(assert (= " + dstTerm + " " + bv64Int(0) + "))", "(check-sat)"].join("\n") + "\n";
      res.havocWitnessOneSmt2 = [...common, "(assert (= " + dstTerm + " " + bv64Int(1) + "))", "(check-sat)"].join("\n") + "\n";
    }
  }
  return res;
}

export type EquivOrigPairQuery = {
  pairIndex: number;
  origPathIndex: number;
  newPathIndex: number;
  smt2: string;
  modelSmt2: string;
  watchVars: readonly string[];
};

export type EquivOrigEmitResult =
  | {
      ok: true;
      origPaths: number;
      newPaths: number;
      feasibleSmt2: string;
      pairQueries: EquivOrigPairQuery[];
    }
  | { ok: false; code: string; message: string };

const MAX_EQUIV_ORIG_PATH_PAIRS = 256;

const X64_EQUIV_PRESERVED_REGS: readonly string[] = ["rsp", "rbx", "rbp", "r12", "r13", "r14", "r15"];

/**
 * Emits SMT-LIB2 bit-vector equivalence queries proving `forall inputs . Out(new) == Out(orig)`
 * across all acyclic execution paths of `origBytes` and `newBytes` from a single shared
 * universally-quantified symbolic pre-state `s0`.
 *
 * Verifies exact equality of the 64-bit return register (`rax`), stack pointer (`rsp`), and
 * preserved callee-saved GPRs (`rbx, rbp, r12..r15`) for every feasible `(origPath, newPath)`
 * pair, plus a non-vacuity feasibility query confirming at least one exit pair is reachable.
 */
export function emitX64EquivOrigSmt2(
  origBytes: readonly number[],
  newBytes: readonly number[],
  opts: {
    argContractKind?: "opaque-ints" | "buf-len-to-u64" | "bytes-slice-to-u64" | "string-to-u64";
    ptrReg?: string;
    lenReg?: string;
    preservedRegs?: readonly string[];
    watchInputRegs?: readonly string[];
    requireXmm15Zero?: boolean;
  } = {},
): EquivOrigEmitResult {
  const decOrig = decodeLeaf(origBytes);
  if (!decOrig.ok) {
    return { ok: false, code: "prove-orig-decode-failed", message: `original decode failed: ${decOrig.message}` };
  }
  const decNew = decodeLeaf(newBytes);
  if (!decNew.ok) {
    return { ok: false, code: "prove-new-decode-failed", message: `replacement decode failed: ${decNew.message}` };
  }

  for (let i = 0; i < decOrig.insns.length; i++) {
    const di = decOrig.insns[i]!;
    if (di.segPrefix !== undefined) {
      return { ok: false, code: "prove-unmodeled-insn", message: `original segment-prefixed instruction (${di.segPrefix}: ${di.opName}) is not modeled` };
    }
  }
  for (let i = 0; i < decNew.insns.length; i++) {
    const di = decNew.insns[i]!;
    if (di.segPrefix !== undefined) {
      return { ok: false, code: "prove-unmodeled-insn", message: `replacement segment-prefixed instruction (${di.segPrefix}: ${di.opName}) is not modeled` };
    }
  }

  const liftOrig = liftAndCheckX64(decOrig.insns);
  if (!liftOrig.ok) {
    return { ok: false, code: "prove-orig-lift-failed", message: `original lift failed: ${liftOrig.mismatches.join("; ")}` };
  }
  const liftNew = liftAndCheckX64(decNew.insns);
  if (!liftNew.ok) {
    return { ok: false, code: "prove-new-lift-failed", message: `replacement lift failed: ${liftNew.mismatches.join("; ")}` };
  }

  const origMap = new Map<number, LiftedInsn>();
  for (let i = 0; i < liftOrig.lifted.length; i++) {
    const li = liftOrig.lifted[i]!;
    origMap.set(li.offset, li);
  }
  const newMap = new Map<number, LiftedInsn>();
  for (let i = 0; i < liftNew.lifted.length; i++) {
    const li = liftNew.lifted[i]!;
    newMap.set(li.offset, li);
  }

  let useAvx512 = false;
  let useVec = false;
  const scanVec = (insns: readonly DecodedInsn[]): void => {
    const checkReg = (r: string | null): void => {
      if (r === null) return;
      if (r.startsWith("zmm") || (r.startsWith("k") && r.length === 2)) {
        useAvx512 = true;
        useVec = true;
      } else if (r.startsWith("xmm") || r.startsWith("ymm")) {
        useVec = true;
      }
    };
    for (let i = 0; i < insns.length; i++) {
      const di = insns[i]!;
      if (di.opClass.startsWith("evex_") || di.opClass === "kmask" || di.opWidth === 512 || di.srcWidth === 512) {
        useAvx512 = true;
        useVec = true;
      } else if (di.opWidth === 128 || di.opWidth === 256 || di.opClass.startsWith("simd") || di.opClass.startsWith("avx") || di.opClass.startsWith("vec")) {
        useVec = true;
      }
      checkReg(di.dstReg);
      checkReg(di.srcReg);
      checkReg(di.srcReg2);
      for (let r = 0; r < di.readsRegs.length; r++) checkReg(di.readsRegs[r] ?? null);
      for (let w = 0; w < di.writesRegs.length; w++) checkReg(di.writesRegs[w] ?? null);
    }
  };
  scanVec(decOrig.insns);
  scanVec(decNew.insns);

  const vecBits: 0 | 256 | 512 = useAvx512 ? 512 : useVec ? 256 : 0;
  const nextSym = { n: 0 };
  const termBudget = { remaining: useVec ? MAX_TERM_CHARS_VEC : MAX_TERM_CHARS };
  const entry = freshState("s0", 0, nextSym, termBudget, vecBits, useAvx512);

  const origRun = runAcyclic(origMap, origBytes.length, cloneState(entry.st), new Set<number>());
  if (!origRun.ok) {
    return { ok: false, code: origRun.code, message: `original symbolic execution failed: ${origRun.message}` };
  }
  const newRun = runAcyclic(newMap, newBytes.length, cloneState(entry.st), new Set<number>());
  if (!newRun.ok) {
    return { ok: false, code: newRun.code, message: `replacement symbolic execution failed: ${newRun.message}` };
  }
  if (origRun.exits.length === 0 || newRun.exits.length === 0) {
    return { ok: false, code: "prove-equiv-no-exits", message: "original or replacement produced zero return paths" };
  }
  const totalPairs = origRun.exits.length * newRun.exits.length;
  if (totalPairs > MAX_EQUIV_ORIG_PATH_PAIRS) {
    return {
      ok: false,
      code: "prove-equiv-path-explosion",
      message: `path pair count ${String(totalPairs)} exceeds ${String(MAX_EQUIV_ORIG_PATH_PAIRS)} cap`,
    };
  }

  // Always bound s0_rsp away from 0 so `(bvsub s0_rsp #x1000)` never wraps 64-bit unsigned arithmetic.
  const preAsserts: string[] = [];
  const argKind = opts.argContractKind ?? "opaque-ints";
  const ptrRegName = opts.ptrReg ?? "rdi";
  const lenRegName = opts.lenReg ?? "rsi";
  const preservedRegs = opts.preservedRegs ?? X64_EQUIV_PRESERVED_REGS;
  const watchInputRegs = opts.watchInputRegs ?? ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const s0Rsp = entry.st.regs.get("rsp") as string;
  preAsserts.push(`(assert (bvugt ${s0Rsp} #x0000000000010000))`);
  let s0Ptr: string | null = null;
  let s0Len: string | null = null;
  if (argKind !== "opaque-ints") {
    const pReg = entry.st.regs.get(ptrRegName);
    const lReg = entry.st.regs.get(lenRegName);
    if (pReg === undefined || lReg === undefined) {
      return {
        ok: false,
        code: "prove-equiv-unsupported-abi",
        message: `unsupported x86-64 buffer registers ptr="${ptrRegName}", len="${lenRegName}"`,
      };
    }
    s0Ptr = pReg;
    s0Len = lReg;
    preAsserts.push(`(assert (bvule ${s0Ptr} (bvsub #xffffffffffffffff ${s0Len})))`);
    // Callee local frame lies strictly below `s0_rsp`; caller-stack buffers (`ptr >= s0_rsp`) are valid inputs!
    preAsserts.push(
      `(assert (or (= ${s0Len} #x0000000000000000) (bvule (bvadd ${s0Ptr} ${s0Len}) (bvsub ${s0Rsp} #x0000000000001000)) (bvuge ${s0Ptr} ${s0Rsp})))`,
    );
  }
  if (opts.requireXmm15Zero === true && entry.st.vecs !== null) {
    const s0Xmm15 = entry.st.vecs.get("xmm15") ?? entry.st.vecs.get("ymm15") ?? entry.st.vecs.get("zmm15");
    if (s0Xmm15 !== undefined) {
      preAsserts.push(`(assert (= ((_ extract 127 0) ${s0Xmm15}) #x00000000000000000000000000000000))`);
    }
  }

  const pairQueries: EquivOrigPairQuery[] = [];
  const allDecls = new Set<string>(entry.decls);
  const feasibleDisjuncts: string[] = [];

  let pairIndex = 0;
  for (let oi = 0; oi < origRun.exits.length; oi++) {
    const oEx = origRun.exits[oi]!;
    if (oEx.loc.kind !== "returned") {
      return { ok: false, code: "prove-equiv-non-return", message: "original exited without ret" };
    }
    if (oEx.overApproximated) {
      return { ok: false, code: "prove-equiv-overapproximated", message: "original symbolic execution over-approximated an instruction" };
    }
    for (let ni = 0; ni < newRun.exits.length; ni++) {
      const nEx = newRun.exits[ni]!;
      if (nEx.loc.kind !== "returned") {
        return { ok: false, code: "prove-equiv-non-return", message: "replacement exited without ret" };
      }
      if (nEx.overApproximated) {
        return { ok: false, code: "prove-equiv-overapproximated", message: "replacement symbolic execution over-approximated an instruction" };
      }

      const declSet = new Set<string>(entry.decls);
      const declLines: string[] = [...entry.decls];
      const addDecl = (d: string): void => {
        if (!declSet.has(d)) {
          declSet.add(d);
          declLines.push(d);
        }
        allDecls.add(d);
      };
      for (let k = 0; k < oEx.decls.length; k++) addDecl(oEx.decls[k]!);
      for (let k = 0; k < nEx.decls.length; k++) addDecl(nEx.decls[k]!);

      const hypTerms: string[] = [...oEx.defs, ...oEx.path, ...nEx.defs, ...nEx.path];
      feasibleDisjuncts.push(
        hypTerms.length === 0 ? "true" : hypTerms.length === 1 ? hypTerms[0]! : "(and " + hypTerms.join(" ") + ")",
      );

      const oRax = oEx.regs.get("rax") as string;
      const nRax = nEx.regs.get("rax") as string;
      const eqTerms: string[] = [`(= ${oRax} ${nRax})`];
      for (let p = 0; p < preservedRegs.length; p++) {
        const regName = preservedRegs[p]!;
        const oReg = oEx.regs.get(regName);
        const nReg = nEx.regs.get(regName);
        if (oReg !== undefined && nReg !== undefined) {
          eqTerms.push(`(= ${oReg} ${nReg})`);
        }
      }
      if (opts.requireXmm15Zero === true && nEx.vecs !== null) {
        const nXmm15 = nEx.vecs.get("xmm15") ?? nEx.vecs.get("ymm15") ?? nEx.vecs.get("zmm15");
        if (nXmm15 !== undefined) {
          eqTerms.push(`(= ((_ extract 127 0) ${nXmm15}) #x00000000000000000000000000000000)`);
        }
      }
      // Enforce ALL symbolic safety obligations (e.g. non-zero divisor, no signed IDIV overflow)
      // on both original and replacement so a faulting original cannot be certified equivalent to
      // a non-faulting replacement.
      for (let s = 0; s < oEx.safetyObligations.length; s++) {
        eqTerms.push(oEx.safetyObligations[s]!);
      }
      for (let s = 0; s < nEx.safetyObligations.length; s++) {
        eqTerms.push(nEx.safetyObligations[s]!);
      }
      // Enforce memory-access safety (bounds & read-only write contract) on EVERY recorded load/store
      // of BOTH original and replacement so unused faulting loads or unauthorized writes cannot prove.
      const addMemAccessObligations = (accesses: readonly RecordedMemAccess[]): void => {
        for (let m = 0; m < accesses.length; m++) {
          const acc = accesses[m]!;
          const wTerm = acc.widthExpr ?? bv64Int(acc.width);
          const noWrap = `(bvule ${acc.addr} (bvsub #xffffffffffffffff ${wTerm}))`;
          const inCalleeStack = `(and ${noWrap} (bvuge ${acc.addr} (bvsub ${s0Rsp} #x0000000000001000)) (bvule (bvadd ${acc.addr} ${wTerm}) ${s0Rsp}))`;
          if (acc.write || argKind === "opaque-ints" || s0Ptr === null || s0Len === null) {
            eqTerms.push(inCalleeStack);
          } else {
            const inBuf = `(and ${noWrap} (bvuge ${acc.addr} ${s0Ptr}) (bvule (bvadd ${acc.addr} ${wTerm}) (bvadd ${s0Ptr} ${s0Len})))`;
            eqTerms.push(`(or ${inCalleeStack} ${inBuf})`);
          }
        }
      };
      addMemAccessObligations(oEx.memAccesses);
      addMemAccessObligations(nEx.memAccesses);
      // Enforce post-state non-stack memory equality across ALL addresses outside the callee's
      // dead local stack `[s0_rsp - 4096, s0_rsp)` so dropped stores always produce a counterexample.
      eqTerms.push(`(= (select ${oEx.mem} equiv_mem_probe) (select ${nEx.mem} equiv_mem_probe))`);
      const postEq = eqTerms.length === 1 ? eqTerms[0]! : "(and " + eqTerms.join(" ") + ")";

      const watchVars: string[] = [];
      for (let w = 0; w < watchInputRegs.length; w++) {
        watchVars.push("s0_" + (watchInputRegs[w] as string));
      }
      watchVars.push("s0_rsp", "equiv_orig_rax", "equiv_new_rax", "equiv_orig_rsp", "equiv_new_rsp");
      const bodyLines: string[] = [
        ...declLines,
        "(declare-const equiv_orig_rax (_ BitVec 64))",
        "(declare-const equiv_new_rax (_ BitVec 64))",
        "(declare-const equiv_orig_rsp (_ BitVec 64))",
        "(declare-const equiv_new_rsp (_ BitVec 64))",
        "(declare-const equiv_mem_probe (_ BitVec 64))",
        ...preAsserts,
        `(assert (or (bvult equiv_mem_probe (bvsub ${s0Rsp} #x0000000000001000)) (bvuge equiv_mem_probe ${s0Rsp})))`,
      ];
      for (let k = 0; k < hypTerms.length; k++) {
        bodyLines.push("(assert " + hypTerms[k]! + ")");
      }
      bodyLines.push(`(assert (= equiv_orig_rax ${oRax}))`);
      bodyLines.push(`(assert (= equiv_new_rax ${nRax}))`);
      bodyLines.push(`(assert (= equiv_orig_rsp ${oEx.regs.get("rsp") as string}))`);
      bodyLines.push(`(assert (= equiv_new_rsp ${nEx.regs.get("rsp") as string}))`);
      bodyLines.push(`(assert (not ${postEq}))`);
      bodyLines.push("(check-sat)");

      const smt2 = ["(set-logic QF_ABV)", "(set-option :produce-models false)", ...bodyLines].join("\n") + "\n";
      const modelSmt2 =
        [
          "(set-logic QF_ABV)",
          "(set-option :produce-models true)",
          ...bodyLines,
          `(get-value (${watchVars.join(" ")}))`,
        ].join("\n") + "\n";

      pairQueries.push({
        pairIndex,
        origPathIndex: oi,
        newPathIndex: ni,
        smt2,
        modelSmt2,
        watchVars,
      });
      pairIndex += 1;
    }
  }

  const anyFeasible =
    feasibleDisjuncts.length === 1 ? feasibleDisjuncts[0]! : "(or " + feasibleDisjuncts.join(" ") + ")";
  const feasibleSmt2 = [
    "(set-logic QF_ABV)",
    "(set-option :produce-models false)",
    ...Array.from(allDecls),
    ...preAsserts,
    `(assert ${anyFeasible})`,
    "(check-sat)",
  ].join("\n") + "\n";

  return {
    ok: true,
    origPaths: origRun.exits.length,
    newPaths: newRun.exits.length,
    feasibleSmt2,
    pairQueries,
  };
}
