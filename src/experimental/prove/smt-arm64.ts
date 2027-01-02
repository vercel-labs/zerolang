/**
 * Sound AArch64 (Linux `linux-aarch64`) symbolic executor and SMT-LIB2 verification-condition
 * emitter over `zerolang`'s `decodeArm64Leaf` IR (`src/verify/decode-arm64.ts`) and AArch64
 * verify profiles (`zerolang-leaf-arm64-v1`, `zerolang-neon-arm64-v1`).
 *
 * Design invariants:
 * - Zero `BigInt` (uses exact `(lo, hi)` pairs and `U65` hex formatting for Node 24 and
 *   `scriptc --strict` parity).
 * - Single instruction model: reuses `decodeArm64Leaf`, `readArm64Word`, `decodeArm64Bitmask`,
 *   `decodeBitmasks`, and `ARM64_*` tables from main's decoder, emulator, and profiles.
 * - Exact AArch64 semantics: 32-bit `wN` writes zero-extend into 64-bit `xN`, `xzr`/`wzr`
 *   reads 0 and discards writes, exact `AddWithCarry` NZCV flags, non-trapping `udiv`/`sdiv`,
 *   and 128-bit integer NEON lanes with zeroing of upper bits on 64-bit/scalar writes.
 * - Fail-closed on any unmodeled instruction (including FP, `svc`, `bl`, `adr`, atomics,
 *   forbidden `x18`, non-`x30` `ret`), missing loop invariants, or missing ranking measures.
 */

import { createHash } from "node:crypto";
import { AARCH64_ARCH } from "../../arch/descriptor.ts";
import { decodeBitmasks } from "../../arm64/emu/arith.ts";
import {
  arm64AdrpPageVa,
  discoverJumpTables,
  type CertifiedJumpTable,
  type JumpTableContext,
} from "../../verify/jump-tables.ts";
import { buildUnrolledFoldChainParts, type UnrolledFoldInfo } from "./unrolled-fold-split.ts";
import { buildFpToBvWitness, lowerFpSpecExprToSmt, splitSmtTopAndClauses, type FpWitnessBoundVar } from "./fp-smt.ts";
import type { FpRoundingMode } from "./fp-ieee.ts";
import { expandArm64FpImm32, expandArm64FpImm64Hi, stepArm64FpInsn } from "./smt-fp-native.ts";
import type { ProveCallerStackWindow } from "./smt-x64.ts";
import { decodeArm64Bitmask, decodeArm64Leaf, readArm64Word, type DecodedInsn } from "../../verify/decode-arm64.ts";
import {
  ARM64_FORBIDDEN_REGS,
  ARM64_REG32,
  ARM64_REG64,
  ARM64_REG_V,
  arm64NormalizeReg,
} from "../../verify/isa-arm64.ts";
import {
  MAX_CUTPOINTS,
  arm64SubRegForSort,
  canonicalArm64Flag,
  canonicalArm64RegBase,
  collectFoldsReferencedByPremiseStage,
  collectUsedFoldNames,
  computeFoldEarliestRequiresUse,
  extendedStackLocSort,
  extendedStackLocWidth,
  findDeltaRegCycle,
  findOverlappingStackSpan,
  isStackParamLoc,
  parseExtendedParamLoc,
  validateArm64LocForSort,
  validateRetExprObservation,
  type CalleeSummaryHint,
  type HintInvariant,
  type ProofHints,
} from "./hints.ts";
import type { ProofPathArm } from "./attestation.ts";
import type { EntryWitnessArmQuery, EntryWitnessPathRecord, EntryWitnessPlan } from "./path-coverage.ts";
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
  computeCutpointSccs,
  validateRoRegionsAgainstCode,
  type CalleeExpectedInputBinding,
  type SmtVc,
  type SmtVcKind,
  type VcEmitResult,
} from "./smt-x64.ts";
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

const ABI_PARAM_REGS: readonly string[] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
const ABI_RET_REGS: readonly string[] = ["x0", "x1"];

const MAX_TERM_CHARS = 262_144;
const MAX_TERM_CHARS_VEC = 8_388_608;
const MAX_SPLIT_PARTS = 128;
const MAX_SPLIT_TOTAL_LINES = 65_536;
const MAX_SPLIT_TOTAL_CHARS = 16_777_216;

const WMASK_BUF = new Uint32Array(2);
const TMASK_BUF = new Uint32Array(2);

function bits(word: number, hi: number, lo: number): number {
  const width = hi - lo + 1;
  const mask = width === 32 ? 0xffffffff : ((1 << width) - 1) >>> 0;
  return ((word >>> lo) & mask) >>> 0;
}

function bit(word: number, pos: number): number {
  return (word >>> pos) & 1;
}

function signExtend(value: number, width: number): number {
  const shift = 32 - width;
  return (value << shift) >> shift;
}

function hexPad(n: number, digits: number): string {
  const s = (n >>> 0).toString(16);
  let pad = "";
  for (let i = s.length; i < digits; i++) pad += "0";
  return pad + s;
}

function bv8Hex(n: number): string {
  return "#x" + hexPad(n & 0xff, 2);
}

function bv16Hex(n: number): string {
  return "#x" + hexPad(n & 0xffff, 4);
}

function bv32Hex(n: number): string {
  return "#x" + hexPad(n >>> 0, 8);
}

function bv64Hex(lo: number, hi: number): string {
  return "#x" + hexPad(hi >>> 0, 8) + hexPad(lo >>> 0, 8);
}

function bv128Hex(w0: number, w1: number, w2: number, w3: number): string {
  return "#x" + hexPad(w3 >>> 0, 8) + hexPad(w2 >>> 0, 8) + hexPad(w1 >>> 0, 8) + hexPad(w0 >>> 0, 8);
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

function bvLit(n: number, width: number): string {
  if (width === 64) return bv64Int(n);
  if (width === 32) return bv32Hex(n);
  if (width === 16) return bv16Hex(n);
  if (width === 8) return bv8Hex(n);
  if (width === 1) return (n & 1) !== 0 ? "#b1" : "#b0";
  return "(_ bv" + String(n >>> 0) + " " + String(width) + ")";
}

function bvZero(width: number): string {
  if (width === 128) return "#x00000000000000000000000000000000";
  if (width === 64) return "#x0000000000000000";
  if (width === 32) return "#x00000000";
  if (width === 16) return "#x0000";
  if (width === 8) return "#x00";
  if (width === 1) return "#b0";
  return "(_ bv0 " + String(width) + ")";
}

function bvAllOnes(width: number): string {
  if (width === 128) return "#xffffffffffffffffffffffffffffffff";
  if (width === 65) return "(concat #b1 #xffffffffffffffff)";
  if (width === 64) return "#xffffffffffffffff";
  if (width === 32) return "#xffffffff";
  if (width === 16) return "#xffff";
  if (width === 8) return "#xff";
  if (width === 1) return "#b1";
  return "(bvnot (_ bv0 " + String(width) + "))";
}

function bvIntMin(width: number): string {
  if (width === 8) return "#x80";
  if (width === 16) return "#x8000";
  if (width === 32) return "#x80000000";
  if (width === 64) return "#x8000000000000000";
  if (width === 65) return "(concat #b1 #x0000000000000000)";
  return "#x80000000000000000000000000000000";
}

function u65ToSmt(u: U65, sort: SpecSort, hex128?: string): string {
  if (sort === "u8") return bv8Hex(u.lo);
  if (sort === "u16") return "#x" + hexPad(u.lo & 0xffff, 4);
  if (sort === "u32" || sort === "f32") return bv32Hex(u.lo);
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

type ExecLoc =
  | { kind: "at"; offset: number }
  | { kind: "returned" };

type PacState = {
  key: "none" | "ia" | "ib";
  signedSym: string;
  origX30: string;
  origSp: string;
};

type RecordedArm64MemAccess = {
  addr: string;
  width: number;
  widthExpr?: string;
  write: boolean;
  requiredAlign: number;
  declCount: number;
  defCount: number;
  pathSnapshot: string[];
};

type Arm64PreCallObligation = {
  siteOffset: number;
  target: number;
  isCall: boolean;
  decls: string[];
  defs: string[];
  path: string[];
  goals: string[];
};

type Arm64CalleeExecCtx = {
  byTarget: Map<number, CalleeSummaryHint>;
  baseCtx: LowerCtx;
  preCallSink: Arm64PreCallObligation[];
  insnMap: Map<number, DecodedInsn>;
};

type RecordedArm64SpAlign = {
  sp: string;
  declCount: number;
  defCount: number;
  pathSnapshot: string[];
};

type RecordedArm64RetCheck = {
  x30: string;
  sp: string;
  declCount: number;
  defCount: number;
  pathSnapshot: string[];
};

type RecordedArm64ArmPrefix = {
  image_offset: number;
  arm: number;
  declCount: number;
  defCount: number;
  pathSnapshot: string[];
};

const MAX_ARM64_JT_ARMS = MAX_JT_ARMS;
const MAX_ARM64_JT_SITES = 64;
const MAX_ARM64_JT_PINNED_BYTES = 4096;

type Arm64RoTableLemmaSpec = {
  va: number;
  byteLen: number;
  entrySize: number;
  entryFnName: string | null;
  byteFnName: string;
  byteFnDef: string;
  byteFnUsed: { used: boolean };
};

type Arm64MergedBranchWitness = {
  insns: number[];
  arms: ProofPathArm[];
  decls: string[];
  defs: string[];
  rodataLemmas: string[];
  path: string[];
};

type RecordedArm64JumpTableCheck = {
  jmpOffset: number;
  targetBv: string;
  allowedTargetVas: readonly string[];
  declCount: number;
  defCount: number;
  roLemmaCount: number;
  pathSnapshot: string[];
};

type Arm64SmtJumpTableCtx = {
  codeVa: number;
  isPie: boolean;
  tablesByJmpOffset: Map<number, CertifiedJumpTable>;
};

function arm64RelocVaExpr(va: number, isPie: boolean): string {
  return isPie ? "(bvadd s0_pie_base " + bv64Int(va) + ")" : bv64Int(va);
}

type Arm64SymState = {
  regs: Map<string, string>;
  vecs: Map<string, string> | null;
  mem: string;
  nf: string;
  zf: string;
  cf: string;
  vf: string;
  pac: PacState;
  loc: ExecLoc;
  path: string[];
  decls: string[];
  defs: string[];
  memAccesses: RecordedArm64MemAccess[];
  spAlignChecks: RecordedArm64SpAlign[];
  retChecks: RecordedArm64RetCheck[];
  jumpTableChecks: RecordedArm64JumpTableCheck[];
  roTableLemmas: readonly Arm64RoTableLemmaSpec[] | null;
  rodataLemmas: string[];
  isPie: boolean;
  visitedInsns: number[];
  takenArms: ProofPathArm[];
  armPrefixes: RecordedArm64ArmPrefix[];
  approxArms: ProofPathArm[];
  overApproximated: boolean;
  exactSnapshot: { declCount: number; defCount: number; pathLen: number } | null;
  nextSym: { n: number };
  termBudget: { remaining: number };
  termCache: Map<string, string>;
  allowFp?: boolean;
  fpRoundingMode?: FpRoundingMode;
};

function markArm64OverApproximated(st: Arm64SymState): void {
  if (!st.overApproximated) {
    st.exactSnapshot = {
      declCount: st.decls.length,
      defCount: st.defs.length,
      pathLen: st.path.length,
    };
    st.overApproximated = true;
  }
}

function chargeChars(budget: { remaining: number }, chars: number): boolean {
  budget.remaining -= chars;
  return budget.remaining >= 0;
}

function isAtomicTerm(expr: string): boolean {
  return expr.indexOf("(") < 0;
}

function bindBv(s: Arm64SymState, w: number, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const key = "bv" + String(w) + ":" + expr;
  const hit = s.termCache.get(key);
  if (hit !== undefined) return hit;
  const sym = "t_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (_ BitVec " + String(w) + "))";
  const def = "(= " + sym + " " + expr + ")";
  s.decls.push(decl);
  s.defs.push(def);
  chargeChars(s.termBudget, decl.length + def.length);
  s.termCache.set(key, sym);
  return sym;
}

function bindBool(s: Arm64SymState, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const key = "bool:" + expr;
  const hit = s.termCache.get(key);
  if (hit !== undefined) return hit;
  const sym = "tb_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " Bool)";
  const def = "(= " + sym + " " + expr + ")";
  s.decls.push(decl);
  s.defs.push(def);
  chargeChars(s.termBudget, decl.length + def.length);
  s.termCache.set(key, sym);
  return sym;
}

function bindMem(s: Arm64SymState, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const key = "mem:" + expr;
  const hit = s.termCache.get(key);
  if (hit !== undefined) return hit;
  const sym = "tm_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (Array (_ BitVec 64) (_ BitVec 8)))";
  const def = "(= " + sym + " " + expr + ")";
  s.decls.push(decl);
  s.defs.push(def);
  chargeChars(s.termBudget, decl.length + def.length);
  s.termCache.set(key, sym);
  return sym;
}

function freshOpaqueBv(s: Arm64SymState, w: number, tag: string): string {
  const sym = tag + "_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (_ BitVec " + String(w) + "))";
  s.decls.push(decl);
  chargeChars(s.termBudget, decl.length);
  return sym;
}

function cloneState(st: Arm64SymState): Arm64SymState {
  const regs = new Map<string, string>();
  for (let i = 0; i < ARM64_REG64.length; i++) {
    const r = ARM64_REG64[i] as string;
    const v = st.regs.get(r);
    if (v !== undefined) regs.set(r, v);
  }
  let vecs: Map<string, string> | null = null;
  if (st.vecs !== null) {
    vecs = new Map<string, string>();
    for (let i = 0; i < ARM64_REG_V.length; i++) {
      const vn = ARM64_REG_V[i] as string;
      const vv = st.vecs.get(vn);
      if (vv !== undefined) vecs.set(vn, vv);
    }
  }
  return {
    regs,
    vecs,
    mem: st.mem,
    nf: st.nf,
    zf: st.zf,
    cf: st.cf,
    vf: st.vf,
    pac: { key: st.pac.key, signedSym: st.pac.signedSym, origX30: st.pac.origX30, origSp: st.pac.origSp },
    loc: st.loc,
    path: st.path.slice(),
    decls: st.decls.slice(),
    defs: st.defs.slice(),
    memAccesses: st.memAccesses.slice(),
    spAlignChecks: st.spAlignChecks.slice(),
    retChecks: st.retChecks.slice(),
    jumpTableChecks: st.jumpTableChecks.slice(),
    roTableLemmas: st.roTableLemmas,
    rodataLemmas: st.rodataLemmas.slice(),
    isPie: st.isPie,
    visitedInsns: st.visitedInsns.slice(),
    takenArms: st.takenArms.slice(),
    armPrefixes: st.armPrefixes.slice(),
    approxArms: st.approxArms.slice(),
    overApproximated: st.overApproximated,
    exactSnapshot: st.exactSnapshot,
    nextSym: st.nextSym,
    termBudget: st.termBudget,
    termCache: new Map<string, string>(st.termCache),
    allowFp: st.allowFp,
    fpRoundingMode: st.fpRoundingMode,
  };
}

function freshState(
  prefix: string,
  offset: number,
  useNeon: boolean,
  nextSym: { n: number },
  termBudget: { remaining: number },
): { st: Arm64SymState; decls: string[] } {
  const regs = new Map<string, string>();
  const decls: string[] = [];
  for (let i = 0; i < ARM64_REG64.length; i++) {
    const r = ARM64_REG64[i] as string;
    if (ARM64_FORBIDDEN_REGS.indexOf(r) >= 0) continue;
    const sym = prefix + "_" + r;
    regs.set(r, sym);
    decls.push("(declare-const " + sym + " (_ BitVec 64))");
  }
  let vecs: Map<string, string> | null = null;
  if (useNeon) {
    vecs = new Map<string, string>();
    for (let i = 0; i < ARM64_REG_V.length; i++) {
      const vn = ARM64_REG_V[i] as string;
      const sym = prefix + "_" + vn;
      vecs.set(vn, sym);
      decls.push("(declare-const " + sym + " (_ BitVec 128))");
    }
  }
  const mem = prefix + "_mem";
  decls.push("(declare-const " + mem + " (Array (_ BitVec 64) (_ BitVec 8)))");
  const nf = prefix + "_nf";
  const zf = prefix + "_zf";
  const cf = prefix + "_cf";
  const vf = prefix + "_vf";
  decls.push("(declare-const " + nf + " Bool)");
  decls.push("(declare-const " + zf + " Bool)");
  decls.push("(declare-const " + cf + " Bool)");
  decls.push("(declare-const " + vf + " Bool)");
  return {
    st: {
      regs,
      vecs,
      mem,
      nf,
      zf,
      cf,
      vf,
      pac: { key: "none", signedSym: "", origX30: "", origSp: "" },
      loc: { kind: "at", offset },
      path: [],
      decls: [],
      defs: [],
      memAccesses: [],
      spAlignChecks: [],
      retChecks: [],
      jumpTableChecks: [],
      roTableLemmas: null,
      rodataLemmas: [],
      isPie: false,
      visitedInsns: [],
      takenArms: [],
      armPrefixes: [],
      approxArms: [],
      overApproximated: false,
      exactSnapshot: null,
      nextSym,
      termBudget,
      termCache: new Map<string, string>(),
    },
    decls,
  };
}

/** Reads GPR `index` (0..31) at 32-bit or 64-bit width. Returns null if forbidden (`x18`). */
function readGprIdx(st: Arm64SymState, index: number, is64: boolean, useSp: boolean): string | null {
  const r = index & 31;
  if (r === 18) return null;
  if (r === 31 && !useSp) {
    return is64 ? bvZero(64) : bvZero(32);
  }
  const base = ARM64_REG64[r] as string;
  const full = st.regs.get(base);
  if (full === undefined) return null;
  if (is64) return full;
  return "((_ extract 31 0) " + full + ")";
}

/** Writes GPR `index` (0..31) at 32-bit or 64-bit width. 32-bit writes zero-extend into 64 bits. */
function writeGprIdx(st: Arm64SymState, index: number, val: string, is64: boolean, useSp: boolean): boolean {
  const r = index & 31;
  if (r === 18) return false;
  if (r === 31 && !useSp) return true;
  const base = ARM64_REG64[r] as string;
  if (!st.regs.has(base)) return false;
  let written: string;
  if (is64) {
    written = bindBv(st, 64, val);
  } else {
    const v32 = bindBv(st, 32, val);
    written = bindBv(st, 64, "(concat #x00000000 " + v32 + ")");
  }
  st.regs.set(base, written);
  if (r === 31 && useSp) {
    recordArm64SpAlign(st, written);
  }
  return true;
}

/** Reads an AArch64 register by spelling (`xN`/`sp`, `wN`/`wsp`, `sN`, `dN`) at the requested spec sort. */
function readRegForSort(st: Arm64SymState, name: string, sort: SpecSort): string | null {
  if (sort === "f32" || sort === "f64" || sort === "vec4f" || sort === "vec2d" || sort === "v128") {
    const m = name.match(/^[sdv](\d+)$/);
    if (m === null || st.vecs === null) return null;
    const idx = Number(m[1]);
    if (!Number.isInteger(idx) || idx < 0 || idx > 31) return null;
    const v = st.vecs.get(ARM64_REG_V[idx] as string);
    if (v === undefined) return null;
    if (sort === "vec4f" || sort === "vec2d" || sort === "v128") return v;
    return sort === "f32" ? "((_ extract 31 0) " + v + ")" : "((_ extract 63 0) " + v + ")";
  }
  if (name === "xzr") return sort === "u64" ? bvZero(64) : null;
  if (name === "wzr") return sort === "u32" ? bvZero(32) : sort === "u16" ? bvZero(16) : sort === "u8" ? bvZero(8) : null;
  const base = canonicalArm64RegBase(name);
  if (base === null) return null;
  const full = st.regs.get(base);
  if (full === undefined) return null;
  const isW = ARM64_REG32.indexOf(name) >= 0;
  if (sort === "u64") {
    return isW ? null : full;
  }
  if (sort === "u32") {
    return isW ? "((_ extract 31 0) " + full + ")" : null;
  }
  if (sort === "u16") {
    return isW && base !== "sp" ? "((_ extract 15 0) " + full + ")" : null;
  }
  if (sort === "u8") {
    return isW && base !== "sp" ? "((_ extract 7 0) " + full + ")" : null;
  }
  return null;
}

function readFlagByName(st: Arm64SymState, name: string): string | null {
  const cf = canonicalArm64Flag(name);
  if (cf === "n") return st.nf;
  if (cf === "z") return st.zf;
  if (cf === "c") return st.cf;
  if (cf === "v") return st.vf;
  return null;
}

function parseArm64VecIdx(reg: string): number | null {
  if (reg.length < 2 || reg.length > 3 || reg.charCodeAt(0) !== 0x76) return null;
  let val = 0;
  for (let i = 1; i < reg.length; i++) {
    const ch = reg.charCodeAt(i);
    if (ch < 0x30 || ch > 0x39) return null;
    if (i === 1 && reg.length === 3 && ch === 0x30) return null;
    val = val * 10 + (ch - 0x30);
  }
  return val >= 0 && val <= 31 ? val : null;
}

function isHex32(s: string): boolean {
  if (s.length !== 32) return false;
  for (let i = 0; i < 32; i++) {
    const ch = s.charCodeAt(i);
    const isDigit = ch >= 0x30 && ch <= 0x39;
    const isLower = ch >= 0x61 && ch <= 0x66;
    const isUpper = ch >= 0x41 && ch <= 0x46;
    if (!isDigit && !isLower && !isUpper) return false;
  }
  return true;
}

function hintExprUsesVec(expr: SpecExpr): boolean {
  switch (expr.op) {
    case "vec_broadcast_eq":
    case "vec_eq":
    case "vec_lane":
    case "vec_lane_sum":
      return true;
    case "param":
    case "result":
    case "let":
    case "var":
    case "acc":
    case "elem":
    case "elem2":
    case "idx":
    case "lit":
    case "mem_unchanged_all":
    case "reg":
    case "entry_reg":
    case "flag":
      return false;
    case "bin":
    case "cmp":
    case "fp_bin":
    case "fp_cmp":
      return hintExprUsesVec(expr.a) || hintExprUsesVec(expr.b);
    case "fp_fma":
      return hintExprUsesVec(expr.a) || hintExprUsesVec(expr.b) || hintExprUsesVec(expr.c);
    case "bitnot":
    case "zext":
    case "sext":
    case "trunc":
    case "not":
    case "fp_un":
    case "fp_pred":
    case "fp_cast":
    case "vec4f_lane":
    case "vec2d_lane":
      return hintExprUsesVec(expr.x);
    case "and":
    case "or": {
      for (let i = 0; i < expr.args.length; i++) {
        if (hintExprUsesVec(expr.args[i] as SpecExpr)) return true;
      }
      return false;
    }
    case "ite":
      return hintExprUsesVec(expr.cond) || hintExprUsesVec(expr.thenExpr) || hintExprUsesVec(expr.elseExpr);
    case "load":
      return hintExprUsesVec(expr.off);
    case "quant":
      return hintExprUsesVec(expr.lo) || hintExprUsesVec(expr.hi) || hintExprUsesVec(expr.body);
    case "fold_at":
      return hintExprUsesVec(expr.index);
    case "frame_outside":
      return hintExprUsesVec(expr.off) || hintExprUsesVec(expr.len);
    case "frame_outside_many":
      return expr.regions.some((r) => hintExprUsesVec(r.off) || hintExprUsesVec(r.len));
  }
}

function hintsUseVec(hints: ProofHints | null): boolean {
  if (hints === null) return false;
  for (let i = 0; i < hints.invariants.length; i++) {
    const inv = hints.invariants[i] as (typeof hints.invariants)[number];
    if (hintExprUsesVec(inv.expr)) return true;
    if (inv.ranking !== null && hintExprUsesVec(inv.ranking)) return true;
  }
  if (hints.retExprs !== undefined) {
    for (let i = 0; i < hints.retExprs.length; i++) {
      if (hintExprUsesVec((hints.retExprs[i] as (typeof hints.retExprs)[number]).expr)) return true;
    }
  }
  return false;
}

function readVecIdx(st: Arm64SymState, index: number): string | null {
  if (st.vecs === null) return null;
  const vn = ARM64_REG_V[index & 31] as string;
  const v = st.vecs.get(vn);
  return v === undefined ? null : v;
}

function writeVecIdx(st: Arm64SymState, index: number, val128: string): boolean {
  if (st.vecs === null) return false;
  const vn = ARM64_REG_V[index & 31] as string;
  if (!st.vecs.has(vn)) return false;
  st.vecs.set(vn, bindBv(st, 128, val128));
  return true;
}

/** Writes low `width` bits (8, 16, 32, 64, 128) into `v[index]`, zeroing all upper bits. */
function writeVecNarrowIdx(st: Arm64SymState, index: number, val: string, width: number): boolean {
  if (width === 128) return writeVecIdx(st, index, val);
  const padBits = 128 - width;
  const padded = "(concat " + bvZero(padBits) + " " + bindBv(st, width, val) + ")";
  return writeVecIdx(st, index, padded);
}

function recordArm64SpAlign(st: Arm64SymState, sp: string): void {
  st.spAlignChecks.push({
    sp,
    declCount: st.decls.length,
    defCount: st.defs.length,
    pathSnapshot: st.path.slice(),
  });
}

function recordArm64RetCheck(st: Arm64SymState): void {
  st.retChecks.push({
    x30: st.regs.get("x30") as string,
    sp: st.regs.get("sp") as string,
    declCount: st.decls.length,
    defCount: st.defs.length,
    pathSnapshot: st.path.slice(),
  });
}

function recordArm64MemAccess(
  st: Arm64SymState,
  addr: string,
  width: number,
  write: boolean,
  requiredAlign: number = 1,
): void {
  st.memAccesses.push({
    addr,
    width,
    write,
    requiredAlign,
    declCount: st.decls.length,
    defCount: st.defs.length,
    pathSnapshot: st.path.slice(),
  });
}

/** Little-endian memory read of `width` bytes (1, 2, 4, 8, 16). */
function loadMem(mem: string, addr: string, width: number): string {
  if (width === 1) return "(select " + mem + " " + addr + ")";
  const bytes: string[] = [];
  for (let i = width - 1; i >= 0; i--) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + bv64Int(i) + ")";
    bytes.push("(select " + mem + " " + a + ")");
  }
  return "(concat " + bytes.join(" ") + ")";
}

function attachArm64RoTableLemmas(st: Arm64SymState, addr: string, width: number): void {
  const specs = st.roTableLemmas;
  if (specs === null) return;
  const boundAddr = bindBv(st, 64, addr);
  for (let i = 0; i < specs.length; i++) {
    const tbl = specs[i] as Arm64RoTableLemmaSpec;
    const tLo = arm64RelocVaExpr(tbl.va, st.isPie);
    const tHi = arm64RelocVaExpr(tbl.va + tbl.byteLen, st.isPie);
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
      st.rodataLemmas.push(lemma);
      chargeChars(st.termBudget, lemma.length);
      // Fallback byte lemmas for unaligned 4-/8-byte reads overlapping `[tLo, tHi)`.
      tbl.byteFnUsed.used = true;
      const notAligned = "(not " + aligned + ")";
      for (let b = 0; b < width; b++) {
        const ab = b === 0 ? boundAddr : "(bvadd " + boundAddr + " " + bv64Int(b) + ")";
        const bCond = "(and " + notAligned + " (bvuge " + ab + " " + tLo + ") (bvult " + ab + " " + tHi + "))";
        const bLemma = "(=> " + bCond + " (= (select s0_mem " + ab + ") (" + tbl.byteFnName + " (bvsub " + ab + " " + tLo + "))))";
        st.rodataLemmas.push(bLemma);
        chargeChars(st.termBudget, bLemma.length);
      }
    } else {
      tbl.byteFnUsed.used = true;
      for (let b = 0; b < width; b++) {
        const ab = b === 0 ? boundAddr : "(bvadd " + boundAddr + " " + bv64Int(b) + ")";
        const cond = "(and (bvuge " + ab + " " + tLo + ") (bvult " + ab + " " + tHi + "))";
        const lemma = "(=> " + cond + " (= (select s0_mem " + ab + ") (" + tbl.byteFnName + " (bvsub " + ab + " " + tLo + "))))";
        st.rodataLemmas.push(lemma);
        chargeChars(st.termBudget, lemma.length);
      }
    }
  }
}

/** Tracked instruction memory read: records bounds obligation without introducing extra address indirection. */
function loadMemTracked(st: Arm64SymState, mem: string, addr: string, width: number): string {
  recordArm64MemAccess(st, addr, width, false, 1);
  if (st.roTableLemmas !== null) attachArm64RoTableLemmas(st, addr, width);
  return loadMem(mem, addr, width);
}

/** Little-endian memory write of `width` bytes (1, 2, 4, 8, 16). */
function storeMem(st: Arm64SymState, mem: string, addr: string, val: string, width: number): string {
  const aSym = bindBv(st, 64, addr);
  recordArm64MemAccess(st, aSym, width, true, 1);
  const vSym = bindBv(st, width * 8, val);
  let cur = mem;
  for (let i = 0; i < width; i++) {
    const byteVal = width === 1 ? vSym : "((_ extract " + String(i * 8 + 7) + " " + String(i * 8) + ") " + vSym + ")";
    const a = i === 0 ? aSym : "(bvadd " + aSym + " " + bv64Int(i) + ")";
    cur = "(store " + cur + " " + a + " " + byteVal + ")";
  }
  return bindMem(st, cur);
}

/** Evaluates an AArch64 4-bit condition code (`0..15`) against PSTATE NZCV. */
function evalArm64CondIdx(st: Arm64SymState, condIdx: number): string {
  const base = condIdx & 0xe;
  let core: string;
  if (base === 0x0) core = st.zf;
  else if (base === 0x2) core = st.cf;
  else if (base === 0x4) core = st.nf;
  else if (base === 0x6) core = st.vf;
  else if (base === 0x8) core = "(and " + st.cf + " (not " + st.zf + "))";
  else if (base === 0xa) core = "(= " + st.nf + " " + st.vf + ")";
  else if (base === 0xc) core = "(and (not " + st.zf + ") (= " + st.nf + " " + st.vf + "))";
  else return "true"; // al (0xe) and nv (0xf) both evaluate to true in A64
  if ((condIdx & 1) !== 0) {
    return "(not " + core + ")";
  }
  return core;
}

/** Sets NZCV flags for `a + b` (`isSub=false`) or `a - b` (`isSub=true`), exact `AddWithCarry`. */
function setAddSubFlags(st: Arm64SymState, a: string, b: string, res: string, isSub: boolean, width: number): void {
  const aS = bindBv(st, width, a);
  const bS = bindBv(st, width, b);
  const rS = bindBv(st, width, res);
  const top = String(width - 1);
  const signA = "((_ extract " + top + " " + top + ") " + aS + ")";
  const signB = "((_ extract " + top + " " + top + ") " + bS + ")";
  const signR = "((_ extract " + top + " " + top + ") " + rS + ")";
  st.nf = bindBool(st, "(= " + signR + " #b1)");
  st.zf = bindBool(st, "(= " + rS + " " + bvZero(width) + ")");
  if (isSub) {
    // AddWithCarry(a, ~b, 1): carry-out is 1 iff unsigned a >= b
    st.cf = bindBool(st, "(bvuge " + aS + " " + bS + ")");
    // Overflow iff sign(a) != sign(b) && sign(res) != sign(a)
    st.vf = bindBool(st, "(and (not (= " + signA + " " + signB + ")) (not (= " + signR + " " + signA + ")))");
  } else {
    // AddWithCarry(a, b, 0): carry-out is 1 iff (a + b) mod 2^W < a
    st.cf = bindBool(st, "(bvult " + rS + " " + aS + ")");
    // Overflow iff sign(a) == sign(b) && sign(res) != sign(a)
    st.vf = bindBool(st, "(and (= " + signA + " " + signB + ") (not (= " + signR + " " + signA + ")))");
  }
}

/** Exact `AddWithCarry(a, bEff, cin)` for variable carry-in (`ADC`/`ADCS`/`SBC`/`SBCS`). */
function computeAddWithCarry(
  st: Arm64SymState,
  a: string,
  bEff: string,
  cinBool: string,
  width: number,
  setFlags: boolean,
): string {
  const aS = bindBv(st, width, a);
  const bS = bindBv(st, width, bEff);
  const cinExt = "(ite " + cinBool + " " + bvLit(1, width + 1) + " " + bvZero(width + 1) + ")";
  const sumExt = bindBv(
    st,
    width + 1,
    "(bvadd (bvadd ((_ zero_extend 1) " + aS + ") ((_ zero_extend 1) " + bS + ")) " + cinExt + ")",
  );
  const res = bindBv(st, width, "((_ extract " + String(width - 1) + " 0) " + sumExt + ")");
  if (setFlags) {
    const top = String(width - 1);
    const signA = "((_ extract " + top + " " + top + ") " + aS + ")";
    const signB = "((_ extract " + top + " " + top + ") " + bS + ")";
    const signR = "((_ extract " + top + " " + top + ") " + res + ")";
    st.nf = bindBool(st, "(= " + signR + " #b1)");
    st.zf = bindBool(st, "(= " + res + " " + bvZero(width) + ")");
    st.cf = bindBool(st, "(= ((_ extract " + String(width) + " " + String(width) + ") " + sumExt + ") #b1)");
    st.vf = bindBool(st, "(and (= " + signA + " " + signB + ") (not (= " + signR + " " + signA + ")))");
  }
  return res;
}

/** Sets NZCV flags for logical flag-setting ops (`ANDS`, `BICS`, `TST`): N, Z updated; C=0, V=0. */
function setLogicalFlags(st: Arm64SymState, res: string, width: number): void {
  const rS = bindBv(st, width, res);
  const top = String(width - 1);
  st.nf = bindBool(st, "(= ((_ extract " + top + " " + top + ") " + rS + ") #b1)");
  st.zf = bindBool(st, "(= " + rS + " " + bvZero(width) + ")");
  st.cf = "false";
  st.vf = "false";
}

/** Applies AArch64 shift (`0=LSL, 1=LSR, 2=ASR, 3=ROR`) by constant `amount` at width `32` or `64`. */
function applyConstShift(val: string, shiftType: number, amount: number, width: number): string {
  const s = amount & (width - 1);
  if (s === 0) return val;
  if (shiftType === 0) return "(bvshl " + val + " " + bvLit(s, width) + ")";
  if (shiftType === 1) return "(bvlshr " + val + " " + bvLit(s, width) + ")";
  if (shiftType === 2) return "(bvashr " + val + " " + bvLit(s, width) + ")";
  return "((_ rotate_right " + String(s) + ") " + val + ")";
}

/** Applies AArch64 extended-register `option` (0..7) and left-shift `imm3` (0..4) to `rm` (64-bit full reg). */
function applyExtendReg(rmFull64: string, option: number, imm3: number, targetWidth: number): string {
  let ext: string;
  const opt = option & 7;
  if (opt === 0) {
    // UXTB
    ext = "((_ zero_extend " + String(targetWidth - 8) + ") ((_ extract 7 0) " + rmFull64 + "))";
  } else if (opt === 1) {
    // UXTH
    ext = "((_ zero_extend " + String(targetWidth - 16) + ") ((_ extract 15 0) " + rmFull64 + "))";
  } else if (opt === 2) {
    // UXTW
    const low32 = "((_ extract 31 0) " + rmFull64 + ")";
    ext = targetWidth === 64 ? "((_ zero_extend 32) " + low32 + ")" : low32;
  } else if (opt === 3) {
    // UXTX
    ext = targetWidth === 64 ? rmFull64 : "((_ extract 31 0) " + rmFull64 + ")";
  } else if (opt === 4) {
    // SXTB
    ext = "((_ sign_extend " + String(targetWidth - 8) + ") ((_ extract 7 0) " + rmFull64 + "))";
  } else if (opt === 5) {
    // SXTH
    ext = "((_ sign_extend " + String(targetWidth - 16) + ") ((_ extract 15 0) " + rmFull64 + "))";
  } else if (opt === 6) {
    // SXTW
    const low32 = "((_ extract 31 0) " + rmFull64 + ")";
    ext = targetWidth === 64 ? "((_ sign_extend 32) " + low32 + ")" : low32;
  } else {
    // SXTX
    ext = targetWidth === 64 ? rmFull64 : "((_ extract 31 0) " + rmFull64 + ")";
  }
  if (imm3 === 0) return ext;
  return "(bvshl " + ext + " " + bvLit(imm3, targetWidth) + ")";
}

/** Logarithmic `CLZ` (count leading zeros) for 32-bit or 64-bit bitvectors. */
function buildClz(st: Arm64SymState, v: string, width: number): string {
  const vS = bindBv(st, width, v);
  if (width === 32) {
    const h16 = bindBool(st, "(= ((_ extract 31 16) " + vS + ") #x0000)");
    const v16 = bindBv(st, 16, "(ite " + h16 + " ((_ extract 15 0) " + vS + ") ((_ extract 31 16) " + vS + "))");
    const h8 = bindBool(st, "(= ((_ extract 15 8) " + v16 + ") #x00)");
    const v8 = bindBv(st, 8, "(ite " + h8 + " ((_ extract 7 0) " + v16 + ") ((_ extract 15 8) " + v16 + "))");
    const h4 = bindBool(st, "(= ((_ extract 7 4) " + v8 + ") #x0)");
    const v4 = bindBv(st, 4, "(ite " + h4 + " ((_ extract 3 0) " + v8 + ") ((_ extract 7 4) " + v8 + "))");
    const h2 = bindBool(st, "(= ((_ extract 3 2) " + v4 + ") #b00)");
    const v2 = bindBv(st, 2, "(ite " + h2 + " ((_ extract 1 0) " + v4 + ") ((_ extract 3 2) " + v4 + "))");
    const h1 = bindBool(st, "(= ((_ extract 1 1) " + v2 + ") #b0)");
    const sum =
      "(bvadd (ite " + h16 + " #x00000010 #x00000000) " +
      "(bvadd (ite " + h8 + " #x00000008 #x00000000) " +
      "(bvadd (ite " + h4 + " #x00000004 #x00000000) " +
      "(bvadd (ite " + h2 + " #x00000002 #x00000000) " +
      "(ite " + h1 + " #x00000001 #x00000000)))))";
    return bindBv(st, 32, "(ite (= " + vS + " #x00000000) #x00000020 " + sum + ")");
  }
  const h32 = bindBool(st, "(= ((_ extract 63 32) " + vS + ") #x00000000)");
  const v32 = bindBv(st, 32, "(ite " + h32 + " ((_ extract 31 0) " + vS + ") ((_ extract 63 32) " + vS + "))");
  const h16 = bindBool(st, "(= ((_ extract 31 16) " + v32 + ") #x0000)");
  const v16 = bindBv(st, 16, "(ite " + h16 + " ((_ extract 15 0) " + v32 + ") ((_ extract 31 16) " + v32 + "))");
  const h8 = bindBool(st, "(= ((_ extract 15 8) " + v16 + ") #x00)");
  const v8 = bindBv(st, 8, "(ite " + h8 + " ((_ extract 7 0) " + v16 + ") ((_ extract 15 8) " + v16 + "))");
  const h4 = bindBool(st, "(= ((_ extract 7 4) " + v8 + ") #x0)");
  const v4 = bindBv(st, 4, "(ite " + h4 + " ((_ extract 3 0) " + v8 + ") ((_ extract 7 4) " + v8 + "))");
  const h2 = bindBool(st, "(= ((_ extract 3 2) " + v4 + ") #b00)");
  const v2 = bindBv(st, 2, "(ite " + h2 + " ((_ extract 1 0) " + v4 + ") ((_ extract 3 2) " + v4 + "))");
  const h1 = bindBool(st, "(= ((_ extract 1 1) " + v2 + ") #b0)");
  const sum =
    "(bvadd (ite " + h32 + " " + bv64Int(32) + " " + bvZero(64) + ") " +
    "(bvadd (ite " + h16 + " " + bv64Int(16) + " " + bvZero(64) + ") " +
    "(bvadd (ite " + h8 + " " + bv64Int(8) + " " + bvZero(64) + ") " +
    "(bvadd (ite " + h4 + " " + bv64Int(4) + " " + bvZero(64) + ") " +
    "(bvadd (ite " + h2 + " " + bv64Int(2) + " " + bvZero(64) + ") " +
    "(ite " + h1 + " " + bv64Int(1) + " " + bvZero(64) + "))))))";
  return bindBv(st, 64, "(ite (= " + vS + " " + bvZero(64) + ") " + bv64Int(64) + " " + sum + ")");
}

/** `CLS` (count leading sign bits minus 1) = `clz(signBit ? ~v : v) - 1`. */
function buildCls(st: Arm64SymState, v: string, width: number): string {
  const vS = bindBv(st, width, v);
  const top = String(width - 1);
  const xored = bindBv(st, width, "(ite (= ((_ extract " + top + " " + top + ") " + vS + ") #b1) (bvnot " + vS + ") " + vS + ")");
  const lz = buildClz(st, xored, width);
  return bindBv(st, width, "(bvsub " + lz + " " + bvLit(1, width) + ")");
}

/** Parallel bit reversal (`RBIT`) for 32-bit or 64-bit bitvectors. */
function buildRbit(st: Arm64SymState, v: string, width: number): string {
  if (width === 32) {
    let cur = bindBv(st, 32, v);
    cur = bindBv(st, 32, "(bvor (bvshl (bvand " + cur + " #x55555555) #x00000001) (bvlshr (bvand " + cur + " #xaaaaaaaa) #x00000001))");
    cur = bindBv(st, 32, "(bvor (bvshl (bvand " + cur + " #x33333333) #x00000002) (bvlshr (bvand " + cur + " #xcccccccc) #x00000002))");
    cur = bindBv(st, 32, "(bvor (bvshl (bvand " + cur + " #x0f0f0f0f) #x00000004) (bvlshr (bvand " + cur + " #xf0f0f0f0) #x00000004))");
    cur = bindBv(st, 32, "(bvor (bvshl (bvand " + cur + " #x00ff00ff) #x00000008) (bvlshr (bvand " + cur + " #xff00ff00) #x00000008))");
    return bindBv(st, 32, "(concat ((_ extract 15 0) " + cur + ") ((_ extract 31 16) " + cur + "))");
  }
  let cur = bindBv(st, 64, v);
  cur = bindBv(st, 64, "(bvor (bvshl (bvand " + cur + " #x5555555555555555) #x0000000000000001) (bvlshr (bvand " + cur + " #xaaaaaaaaaaaaaaaa) #x0000000000000001))");
  cur = bindBv(st, 64, "(bvor (bvshl (bvand " + cur + " #x3333333333333333) #x0000000000000002) (bvlshr (bvand " + cur + " #xcccccccccccccccc) #x0000000000000002))");
  cur = bindBv(st, 64, "(bvor (bvshl (bvand " + cur + " #x0f0f0f0f0f0f0f0f) #x0000000000000004) (bvlshr (bvand " + cur + " #xf0f0f0f0f0f0f0f0) #x0000000000000004))");
  cur = bindBv(st, 64, "(bvor (bvshl (bvand " + cur + " #x00ff00ff00ff00ff) #x0000000000000008) (bvlshr (bvand " + cur + " #xff00ff00ff00ff00) #x0000000000000008))");
  cur = bindBv(st, 64, "(bvor (bvshl (bvand " + cur + " #x0000ffff0000ffff) #x0000000000000010) (bvlshr (bvand " + cur + " #xffff0000ffff0000) #x0000000000000010))");
  return bindBv(st, 64, "(concat ((_ extract 31 0) " + cur + ") ((_ extract 63 32) " + cur + "))");
}

function buildRevBytes(v: string, width: number, groupBytes: number): string {
  const totalBytes = width / 8;
  const parts: string[] = [];
  for (let g = totalBytes - groupBytes; g >= 0; g -= groupBytes) {
    for (let b = 0; b < groupBytes; b++) {
      const byteIdx = g + b;
      parts.push("((_ extract " + String(byteIdx * 8 + 7) + " " + String(byteIdx * 8) + ") " + v + ")");
    }
  }
  return "(concat " + parts.join(" ") + ")";
}

type StepOutcome =
  | { ok: true; next: Arm64SymState[] }
  | { ok: false; code: string; message: string };

function unmodeled(ins: DecodedInsn, reason?: string): StepOutcome {
  return {
    ok: false,
    code: "prove-unmodeled-insn",
    message:
      reason !== undefined
        ? `${reason} ('${ins.opName}' at offset 0x${ins.offset.toString(16)})`
        : `unmodeled AArch64 instruction '${ins.opName}' (${ins.opClass}) at offset 0x${ins.offset.toString(16)}`,
  };
}

function readCodeLiteralLe(bytes: readonly number[], targetOffset: number, width: number): string | null {
  if (targetOffset < 0 || targetOffset + width > bytes.length) return null;
  let hex = "#x";
  for (let i = width - 1; i >= 0; i--) {
    const b = bytes[targetOffset + i] as number;
    hex += hexPad(b & 0xff, 2);
  }
  return hex;
}

function stepDataProcImm(
  st: Arm64SymState,
  ins: DecodedInsn,
  word: number,
  jtCtx: Arm64SmtJumpTableCtx | null = null,
): StepOutcome {
  const op0 = bits(word, 25, 23);
  const nextOff = ins.offset + 4;

  // PC-relative ADR / ADRP: modeled strictly when a certified JumpTableContext supplies `codeVa`.
  if (op0 === 0 || op0 === 1) {
    if (jtCtx === null || ins.immediate === null || ins.dstReg === null) {
      return unmodeled(ins, "PC-relative address formation is not modeled");
    }
    const rd = bits(word, 4, 0);
    const isAdrp = bit(word, 31) === 1;
    const targetVa = isAdrp
      ? arm64AdrpPageVa(jtCtx.codeVa + ins.offset, ins.immediate)
      : jtCtx.codeVa + ins.offset + ins.immediate;
    if (!Number.isSafeInteger(targetVa) || targetVa < 0) {
      return unmodeled(ins, "PC-relative target VA out of safe integer range");
    }
    // For PIE (`isPie === true`), `s0_pie_base` is 4 KiB page-aligned, so
    // `((s0_pie_base + pcVa) & ~0xfff) + imm == s0_pie_base + arm64AdrpPageVa(pcVa, imm)` exactly.
    if (!writeGprIdx(st, rd, arm64RelocVaExpr(targetVa, jtCtx.isPie), true, false)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Add/Subtract (immediate)
  if (op0 === 2) {
    const sf = bit(word, 31) === 1;
    const isSub = bit(word, 30) === 1;
    const setFlags = bit(word, 29) === 1;
    const sh = bit(word, 22);
    const imm12 = bits(word, 21, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const w = sf ? 64 : 32;
    const imm = sh === 1 ? ((imm12 << 12) >>> 0) : imm12;
    const a = readGprIdx(st, rn, sf, true);
    if (a === null) return unmodeled(ins, "forbidden register");
    const b = bvLit(imm, w);
    const res = bindBv(st, w, (isSub ? "(bvsub " : "(bvadd ") + a + " " + b + ")");
    if (setFlags) setAddSubFlags(st, a, b, res, isSub, w);
    if (!writeGprIdx(st, rd, res, sf, !setFlags)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Logical (immediate)
  if (op0 === 4) {
    const sf = bit(word, 31) === 1;
    const opc = bits(word, 30, 29);
    const nBit = bit(word, 22);
    const immr = bits(word, 21, 16);
    const imms = bits(word, 15, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const mask = decodeArm64Bitmask(nBit, imms, immr, sf);
    if (mask === null) return unmodeled(ins, "invalid bitmask immediate");
    const w = sf ? 64 : 32;
    const a = readGprIdx(st, rn, sf, false);
    if (a === null) return unmodeled(ins, "forbidden register");
    const mLit = sf ? bv64Hex(mask.lo, mask.hi) : bv32Hex(mask.lo);
    let res: string;
    if (opc === 0 || opc === 3) {
      res = bindBv(st, w, "(bvand " + a + " " + mLit + ")");
    } else if (opc === 1) {
      res = rn === 31 ? mLit : bindBv(st, w, "(bvor " + a + " " + mLit + ")");
    } else {
      res = bindBv(st, w, "(bvxor " + a + " " + mLit + ")");
    }
    const setFlags = opc === 3;
    if (setFlags) setLogicalFlags(st, res, w);
    if (!writeGprIdx(st, rd, res, sf, !setFlags)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Move wide (immediate): MOVN (0), MOVZ (2), MOVK (3)
  if (op0 === 5) {
    const sf = bit(word, 31) === 1;
    const opc = bits(word, 30, 29);
    const hw = bits(word, 22, 21);
    const imm16 = bits(word, 20, 5);
    const rd = bits(word, 4, 0);
    const w = sf ? 64 : 32;
    if (opc === 1 || (!sf && hw >= 2)) return unmodeled(ins);
    if (opc === 0 || opc === 2) {
      let lo = 0;
      let hi = 0;
      if (hw === 0) lo = imm16;
      else if (hw === 1) lo = (imm16 << 16) >>> 0;
      else if (hw === 2) hi = imm16;
      else hi = (imm16 << 16) >>> 0;
      if (opc === 0) {
        lo = (~lo) >>> 0;
        hi = sf ? ((~hi) >>> 0) : 0;
      }
      const lit = sf ? bv64Hex(lo, hi) : bv32Hex(lo);
      if (!writeGprIdx(st, rd, lit, sf, false)) return unmodeled(ins, "forbidden register");
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
    // MOVK (opc === 3)
    const oldVal = readGprIdx(st, rd, sf, false);
    if (oldVal === null) return unmodeled(ins, "forbidden register");
    let keepLo = 0xffffffff;
    let keepHi = sf ? 0xffffffff : 0;
    let insLo = 0;
    let insHi = 0;
    if (hw === 0) { keepLo = 0xffff0000; insLo = imm16; }
    else if (hw === 1) { keepLo = 0x0000ffff; insLo = (imm16 << 16) >>> 0; }
    else if (hw === 2) { keepHi = 0xffff0000; insHi = imm16; }
    else { keepHi = 0x0000ffff; insHi = (imm16 << 16) >>> 0; }
    const keepLit = sf ? bv64Hex(keepLo, keepHi) : bv32Hex(keepLo);
    const insLit = sf ? bv64Hex(insLo, insHi) : bv32Hex(insLo);
    const res = bindBv(st, w, "(bvor (bvand " + oldVal + " " + keepLit + ") " + insLit + ")");
    if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Bitfield: SBFM (0), BFM (1), UBFM (2)
  if (op0 === 6) {
    const sf = bit(word, 31) === 1;
    const opc = bits(word, 30, 29);
    const nBit = bit(word, 22);
    const immr = bits(word, 21, 16);
    const imms = bits(word, 15, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const w = sf ? 64 : 32;
    if (opc === 3 || (sf ? 1 : 0) !== nBit || (!sf && (immr >= 32 || imms >= 32))) {
      return unmodeled(ins);
    }
    const src = readGprIdx(st, rn, sf, false);
    if (src === null) return unmodeled(ins, "forbidden register");

    let res: string | null = null;
    // Fast direct SMT forms for common aliases (mathematically identical to wmask/tmask)
    if (opc === 0 && imms === w - 1) {
      // ASR #immr
      res = immr === 0 ? src : bindBv(st, w, "(bvashr " + src + " " + bvLit(immr, w) + ")");
    } else if (opc === 0 && immr === 0 && (imms === 7 || imms === 15 || (sf && imms === 31))) {
      // SXTB / SXTH / SXTW
      const srcBits = imms + 1;
      res = bindBv(st, w, "((_ sign_extend " + String(w - srcBits) + ") ((_ extract " + String(imms) + " 0) " + src + "))");
    } else if (opc === 2 && imms === w - 1) {
      // LSR #immr
      res = immr === 0 ? src : bindBv(st, w, "(bvlshr " + src + " " + bvLit(immr, w) + ")");
    } else if (opc === 2 && imms + 1 === immr) {
      // LSL #(w - immr)
      res = bindBv(st, w, "(bvshl " + src + " " + bvLit(w - immr, w) + ")");
    } else if (opc === 2 && immr === 0 && (imms === 7 || imms === 15 || (sf && imms === 31))) {
      // UXTB / UXTH / UXTW
      const srcBits = imms + 1;
      res = bindBv(st, w, "((_ zero_extend " + String(w - srcBits) + ") ((_ extract " + String(imms) + " 0) " + src + "))");
    }

    if (res === null) {
      if (!decodeBitmasks(nBit, imms, immr, sf, false, WMASK_BUF, TMASK_BUF)) {
        return unmodeled(ins, "invalid bitfield mask");
      }
      const wLo = WMASK_BUF[0] as number;
      const wHi = sf ? (WMASK_BUF[1] as number) : 0;
      const tLo = TMASK_BUF[0] as number;
      const tHi = sf ? (TMASK_BUF[1] as number) : 0;
      const wLit = sf ? bv64Hex(wLo, wHi) : bv32Hex(wLo);
      const nwLit = sf ? bv64Hex((~wLo) >>> 0, (~wHi) >>> 0) : bv32Hex((~wLo) >>> 0);
      const tLit = sf ? bv64Hex(tLo, tHi) : bv32Hex(tLo);
      const ntLit = sf ? bv64Hex((~tLo) >>> 0, (~tHi) >>> 0) : bv32Hex((~tLo) >>> 0);
      const rot = immr === 0 ? src : bindBv(st, w, "((_ rotate_right " + String(immr) + ") " + src + ")");
      let dVal = bvZero(w);
      if (opc === 1) {
        const curDst = readGprIdx(st, rd, sf, false);
        if (curDst === null) return unmodeled(ins, "forbidden register");
        dVal = curDst;
      }
      const bot =
        opc === 1
          ? bindBv(st, w, "(bvor (bvand " + rot + " " + wLit + ") (bvand " + dVal + " " + nwLit + "))")
          : bindBv(st, w, "(bvand " + rot + " " + wLit + ")");
      let top = bvZero(w);
      if (opc === 0) {
        const signExpr = "((_ extract " + String(imms) + " " + String(imms) + ") " + src + ")";
        top = "(ite (= " + signExpr + " #b1) " + bvAllOnes(w) + " " + bvZero(w) + ")";
      } else if (opc === 1) {
        top = dVal;
      }
      res =
        opc === 2
          ? bindBv(st, w, "(bvand " + bot + " " + tLit + ")")
          : bindBv(st, w, "(bvor (bvand " + top + " " + ntLit + ") (bvand " + bot + " " + tLit + "))");
    }

    if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Extract: EXTR / ROR (immediate)
  if (op0 === 7) {
    const sf = bit(word, 31) === 1;
    const op21 = bits(word, 30, 29);
    const nBit = bit(word, 22);
    const o0 = bit(word, 21);
    const rm = bits(word, 20, 16);
    const imms = bits(word, 15, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const w = sf ? 64 : 32;
    if (op21 !== 0 || o0 !== 0 || (sf ? 1 : 0) !== nBit || (!sf && imms >= 32)) return unmodeled(ins);
    const nVal = readGprIdx(st, rn, sf, false);
    const mVal = readGprIdx(st, rm, sf, false);
    if (nVal === null || mVal === null) return unmodeled(ins, "forbidden register");
    let res: string;
    if (imms === 0) {
      res = mVal;
    } else if (rn === rm) {
      res = bindBv(st, w, "((_ rotate_right " + String(imms) + ") " + nVal + ")");
    } else {
      res = bindBv(st, w, "((_ extract " + String(w + imms - 1) + " " + String(imms) + ") (concat " + nVal + " " + mVal + "))");
    }
    if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  return unmodeled(ins);
}

function freshArm64UndefBv(st: Arm64SymState, bitsWidth: number): string {
  const sym = "u_" + String(st.nextSym.n);
  st.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (_ BitVec " + String(bitsWidth) + "))";
  st.decls.push(decl);
  chargeChars(st.termBudget, decl.length);
  return sym;
}

function freshArm64UndefBool(st: Arm64SymState): string {
  const sym = "ub_" + String(st.nextSym.n);
  st.nextSym.n += 1;
  const decl = "(declare-const " + sym + " Bool)";
  st.decls.push(decl);
  chargeChars(st.termBudget, decl.length);
  return sym;
}

/**
 * General Hoare callee summary engine for AArch64 (ported from `smt-wasm32.ts:2807-3050`,
 * Hoare 1969 / Boogie): checks callee `requires`, AAPCS64 16B SP alignment, implicit
 * parameter bounds, pointer safety & disjointness, and stack-frame bounds in a dedicated
 * pre-call VC snapshot before any post-call havocs; havocs clobbered GPR/NEON/NZCV registers
 * and modified memory; and assumes callee `ensures` (including `frame_outside`,
 * `mem_unchanged_all`, quantifiers, FP, and folds) guarded by call preconditions inside an
 * isolated callee frame.
 */
function applyArm64HoareCalleeSummary(
  st: Arm64SymState,
  summary: CalleeSummaryHint,
  baseCtx: LowerCtx,
  isCall: boolean,
  siteOffset: number,
  preCallSink: Arm64PreCallObligation[],
): { ok: true } | { ok: false; code: string; message: string } {
  const hoare = summary.hoare;
  if (hoare === undefined) {
    return { ok: false, code: "prove-lower-error", message: "missing Hoare summary payload" };
  }
  const cSpec = hoare.spec;
  const cHints = hoare.hints;
  const cBindings = buildBindings(cSpec, cHints);
  if (!cBindings.ok) return cBindings;

  const curSp = st.regs.get("sp") as string;
  const curX30 = st.regs.get("x30") as string;
  const callerPrivBytes = baseCtx.spec.stackBytes + baseCtx.spec.redZoneBytes;
  const callerPrivLo = callerPrivBytes > 0 ? "(bvsub s0_sp " + bv64Int(callerPrivBytes) + ")" : null;
  const calleePrivBytes = Math.max(cSpec.stackBytes + cSpec.redZoneBytes, summary.stackBytes ?? 0);
  const calleePrivLo = calleePrivBytes > 0 ? "(bvsub " + curSp + " " + bv64Int(calleePrivBytes) + ")" : null;

  const calleePreState: Arm64SymState = {
    ...st,
    regs: new Map(st.regs),
    vecs: st.vecs !== null ? new Map(st.vecs) : null,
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
    retBindings: cBindings.retBindings,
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
    const ptrTerm = readParamTerm(calleePreState, cSpec, cBindings.paramBindings, f.ptr);
    if (cntLow === null || ptrTerm === null) {
      return { ok: false, code: "prove-callee-binding-mismatch", message: `callee fold '${f.name}' missing pointer or count binding` };
    }
    if (cntLow.safe !== "true") preGoals.push(cntLow.safe);
    const cntSort = exprSort(cntExpr, calleePreCtx);
    const cntTerm = cntSort === "u64" ? cntLow.term : "((_ zero_extend " + String(64 - sortWidth(cntSort)) + ") " + cntLow.term + ")";
    const ptr2Name = f.ptr2 ?? null;
    const ptr2Term = ptr2Name !== null ? readParamTerm(calleePreState, cSpec, cBindings.paramBindings, ptr2Name) : null;
    if (ptr2Name !== null && ptr2Term === null) {
      return { ok: false, code: "prove-callee-binding-mismatch", message: `callee fold '${f.name}' missing secondary pointer '${ptr2Name}' binding` };
    }
    preGoals.push("(bvult " + cntTerm + " #xffffffffffffffff)");
    const initLow = lowerExprChecked(f.init, calleePreCtx);
    if (initLow === null) return { ok: false, code: "prove-lower-error", message: `cannot lower callee fold '${f.name}' init` };
    if (initLow.safe !== "true") preGoals.push(initLow.safe);
    const baseAx = "(= (" + fnName + " " + bvZero(64) + ") " + initLow.term + ")";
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

  // AAPCS64 mandates 16-byte stack pointer alignment at every call / tail-call boundary.
  preGoals.push("(= ((_ extract 3 0) " + curSp + ") #x0)");

  const hasCalleePtrParam = cSpec.params.some((p) => p.kind === "ptr");
  if (!isCall) {
    preGoals.push("(= " + curSp + " s0_sp)");
    preGoals.push("(= " + curX30 + " s0_x30)");
    if (st.pac.key !== "none") {
      return {
        ok: false,
        code: "prove-pac-unauthenticated",
        message: "tail branch to callee while x30 holds an unauthenticated PAC signature",
      };
    }
  }
  if (calleePrivBytes > 0 || hasCalleePtrParam) {
    preGoals.push("(bvuge " + curSp + " " + bv64Int(calleePrivBytes + 16) + ")");
    preGoals.push("(bvule " + curSp + " #xffffffffffff0000)");
  }
  if (calleePrivLo !== null) {
    preGoals.push(
      callerPrivLo !== null
        ? "(and (bvuge " + calleePrivLo + " " + callerPrivLo + ") (bvule " + curSp + " s0_sp))"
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
        ? curSp
        : "(bvadd " + curSp + " " + bv64Int(calleeCw.forbiddenPrefixBytes) + ")";
    const cwHi = "(bvadd " + curSp + " " + bv64Int(calleeCwHiOff) + ")";
    preGoals.push("(bvuge " + cwLo + " " + curSp + ")");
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
  const calleeDisjointHi =
    calleeCwHiOff > 0 ? "(bvadd " + curSp + " " + bv64Int(calleeCwHiOff) + ")" : curSp;

  // Check every callee parameter's implicit preconditions (int bounds, float finite_only, ptr span/non-null/stack-sep/memAccess).
  const calleeStackLo = calleePrivLo ?? curSp;
  const ptrIntervals = new Map<string, { base: string; span: string; end: string }>();
  for (let i = 0; i < cSpec.params.length; i++) {
    const p = cSpec.params[i] as SpecParam;
    const pTerm = readParamTerm(calleePreState, cSpec, cBindings.paramBindings, p.name);
    if (pTerm === null) {
      return { ok: false, code: "prove-callee-binding-mismatch", message: `callee param '${p.name}' has no valid register binding` };
    }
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
        const spRes = lowerSpanExprU64(p.spanExpr, calleePreState, cSpec, cBindings.paramBindings, st.termBudget);
        if (spRes === null) {
          return { ok: false, code: "prove-callee-binding-mismatch", message: `callee pointer '${p.name}' spanExpr cannot be lowered` };
        }
        for (let k = 0; k < spRes.noOverflow.length; k++) {
          preGoals.push(spRes.noOverflow[k] as string);
          reqGuardParts.push(spRes.noOverflow[k] as string);
        }
        spanTerm = spRes.term;
      } else if (p.spanParam !== null) {
        spanTerm = readParamAsU64(calleePreState, cSpec, cBindings.paramBindings, p.spanParam);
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
      ptrIntervals.set(p.name, { base: pTerm, span: spanTerm, end: endExpr });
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
    const a = ptrIntervals.get(pair[0]);
    const b = ptrIntervals.get(pair[1]);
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

  // Havoc clobbered GPRs, NEON vectors, NZCV flags, and modified memory.
  const provesMemUnchangedAll = cSpec.ensures.some((e) => e.op === "mem_unchanged_all");
  const hasWritableCalleeCw = calleeCw !== null && calleeCw.writable && calleeCw.windowBytes > 0;
  const needMemHavoc = !provesMemUnchangedAll || calleePrivBytes > 0 || hasWritableCalleeCw;
  for (let i = 0; i < summary.clobbers.length; i++) {
    const cl = summary.clobbers[i] as string;
    if (cl === "mem" || cl === "flags" || cl === "nzcv") {
      continue;
    } else if (/^v\d+$/.test(cl)) {
      if (st.vecs !== null && st.vecs.has(cl)) {
        st.vecs.set(cl, freshArm64UndefBv(st, 128));
      }
    } else {
      const norm = arm64NormalizeReg(cl);
      if (norm === "sp" || norm === "xzr") continue;
      if (st.regs.has(norm)) {
        st.regs.set(norm, freshArm64UndefBv(st, 64));
      } else {
        return {
          ok: false,
          code: "prove-unmodeled-clobber",
          message: `callee summary clobber '${cl}' is not modeled by the AArch64 prover`,
        };
      }
    }
  }
  st.nf = freshArm64UndefBool(st);
  st.zf = freshArm64UndefBool(st);
  st.cf = freshArm64UndefBool(st);
  st.vf = freshArm64UndefBool(st);

  if (needMemHavoc) {
    const postMemSym = "um_" + String(st.nextSym.n);
    st.nextSym.n += 1;
    const mDecl = "(declare-const " + postMemSym + " (Array (_ BitVec 64) (_ BitVec 8)))";
    st.decls.push(mDecl);
    chargeChars(st.termBudget, mDecl.length);
    st.mem = postMemSym;
  }

  // Assume callee `ensures` guarded by call preconditions in an isolated post-call callee frame.
  const calleePostCtx: LowerCtx = {
    ...calleePreCtx,
    entryState: calleePreState,
    curState: st,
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
    if (term.startsWith("(forall ((")) {
      const bindersEnd = term.indexOf(")) ");
      if (bindersEnd > 0) {
        const prefix = term.slice(0, bindersEnd + 3);
        const body = term.slice(bindersEnd + 3, term.length - 1);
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
      preCallSink.push({
        siteOffset,
        target: summary.target,
        isCall,
        decls: st.decls.slice(),
        defs: st.defs.slice(),
        path: st.path.slice(),
        goals: [reqGuard !== null ? "(=> " + reqGuard + " " + ens.safe + ")" : ens.safe],
      });
    }
    const guarded = guardEnsTerm(reqGuard, ens.term);
    st.path.push(guarded);
    chargeChars(st.termBudget, guarded.length);
  }
  return { ok: true };
}

function applyArm64CalleeSummary(
  st: Arm64SymState,
  summary: CalleeSummaryHint,
  baseCtx: LowerCtx,
  isCall: boolean,
  siteOffset: number,
  preCallSink: Arm64PreCallObligation[],
): { ok: true } | { ok: false; code: string; message: string } {
  markArm64OverApproximated(st);
  // Non-tail `bl` writes `x30` (LR) with the return address BEFORE entering the callee,
  // so callee preconditions, implicit param checks, and `__pre_x30`/`__pre_w30` snapshots
  // observe BL's new LR rather than the caller's old LR (and omitting LR save/restore is
  // still caught by `vc_ret_integrity`). Preserve `st.pac` across `bl` so a PAC-signed
  // non-leaf caller that saves and restores its signed LR can still authenticate at `autiasp`
  // / `retaa`, while returning without restoring or authenticating still fails closed.
  if (isCall) {
    st.regs.set("x30", freshArm64UndefBv(st, 64));
  }
  if (summary.hoare !== undefined) {
    return applyArm64HoareCalleeSummary(st, summary, baseCtx, isCall, siteOffset, preCallSink);
  }
  const curSp = st.regs.get("sp") as string;
  const curX30 = st.regs.get("x30") as string;
  const callerPrivBytes = baseCtx.spec.stackBytes + baseCtx.spec.redZoneBytes;
  const callerPrivLo = callerPrivBytes > 0 ? "(bvsub s0_sp " + bv64Int(callerPrivBytes) + ")" : null;
  const calleePrivBytes = summary.stackBytes ?? 0;
  const calleePrivLo = calleePrivBytes > 0 ? "(bvsub " + curSp + " " + bv64Int(calleePrivBytes) + ")" : null;

  const preCtx: LowerCtx = { ...baseCtx, curState: st, vars: new Map<string, string>() };
  const preGoals: string[] = [];
  for (let i = 0; i < summary.requires.length; i++) {
    const req = lowerExprChecked(summary.requires[i] as SpecExpr, preCtx);
    if (req === null) return { ok: false, code: "prove-lower-error", message: "cannot lower callee_summary.requires" };
    preGoals.push(req.term);
  }

  // AAPCS64 mandates 16-byte stack pointer alignment at every call / tail-call boundary.
  preGoals.push("(= ((_ extract 3 0) " + curSp + ") #x0)");

  const hasCalleePtrParam =
    summary.implicitParams !== undefined && summary.implicitParams.some((ip) => ip.kind === "ptr");

  if (!isCall) {
    // Tail `b` transfers control directly to the callee with caller's entry stack and link register intact.
    preGoals.push("(= " + curSp + " s0_sp)");
    preGoals.push("(= " + curX30 + " s0_x30)");
    if (st.pac.key !== "none") {
      return {
        ok: false,
        code: "prove-pac-unauthenticated",
        message: "tail branch to callee while x30 holds an unauthenticated PAC signature",
      };
    }
  }

  if (calleePrivBytes > 0 || hasCalleePtrParam) {
    preGoals.push("(bvuge " + curSp + " " + bv64Int(calleePrivBytes + 16) + ")");
    preGoals.push("(bvule " + curSp + " #xffffffffffff0000)");
  }
  if (calleePrivLo !== null) {
    preGoals.push(
      callerPrivLo !== null
        ? "(and (bvuge " + calleePrivLo + " " + callerPrivLo + ") (bvule " + curSp + " s0_sp))"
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

  const ptrIntervals = new Map<string, { base: string; span: string; end: string }>();
  if (summary.implicitParams !== undefined) {
    const readImplicitSpan64 = (
      spanReg: string | null,
      spanMinusReg: string | null | undefined,
      spanSort: SpecSort | null,
      fixedSpan: number | null,
    ): string | null => {
      if (spanReg !== null) {
        const sort = spanSort ?? "u64";
        const raw = readRegForSort(st, spanReg, sort);
        if (raw === null) return null;
        if (spanMinusReg !== undefined && spanMinusReg !== null) {
          if (sort !== "u64") return null;
          const minusRaw = readRegForSort(st, spanMinusReg, "u64");
          if (minusRaw === null) return null;
          return "(bvsub " + raw + " " + minusRaw + ")";
        }
        if (sort === "u32") return "((_ zero_extend 32) " + raw + ")";
        if (sort === "u8") return "((_ zero_extend 56) " + raw + ")";
        return raw;
      }
      if (fixedSpan !== null) return bv64Int(fixedSpan);
      return null;
    };
    const calleeStackLo = calleePrivLo ?? curSp;
    for (let i = 0; i < summary.implicitParams.length; i++) {
      const ip = summary.implicitParams[i] as NonNullable<CalleeSummaryHint["implicitParams"]>[number];
      if (ip.kind === "int") {
        const rawArgTerm = readRegForSort(st, ip.reg, ip.sort);
        if (rawArgTerm === null) {
          return { ok: false, code: "prove-binding-error", message: `invalid callee implicit parameter register '${ip.reg}'` };
        }
        let argTerm = rawArgTerm;
        if (ip.minusReg !== undefined && ip.minusReg !== null) {
          if (ip.sort !== "u64") {
            return { ok: false, code: "prove-binding-error", message: `callee implicit parameter '${ip.reg}' minus_reg requires u64 sort` };
          }
          const minusTerm = readRegForSort(st, ip.minusReg, "u64");
          if (minusTerm === null) {
            return { ok: false, code: "prove-binding-error", message: `invalid callee implicit parameter minus_reg '${ip.minusReg}'` };
          }
          argTerm = "(bvsub " + rawArgTerm + " " + minusTerm + ")";
        }
        if (ip.min !== null) preGoals.push("(bvuge " + argTerm + " " + u65ToSmt(ip.min, ip.sort) + ")");
        if (ip.max !== null) preGoals.push("(bvule " + argTerm + " " + u65ToSmt(ip.max, ip.sort) + ")");
      } else {
        const argTerm = readRegForSort(st, ip.reg, "u64");
        if (argTerm === null) {
          return { ok: false, code: "prove-binding-error", message: `invalid callee implicit pointer register '${ip.reg}'` };
        }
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
        preGoals.push(
          "(or (bvule " + endExpr + " " + calleeStackLo + ") (bvuge " + argTerm + " " + curSp + ") (= " + spanTerm + " " + bv64Int(0) + "))",
        );
        if (ip.name !== undefined) {
          ptrIntervals.set(ip.name, { base: argTerm, span: spanTerm, end: endExpr });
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
      const a = ptrIntervals.get(pair[0]);
      const b = ptrIntervals.get(pair[1]);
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

  const preVars = new Map<string, string>();
  for (const [rName, rVal] of st.regs) {
    preVars.set("__pre_" + rName, rVal);
    if (rName.startsWith("x")) {
      const idx = rName.slice(1);
      preVars.set("__pre_w" + idx, "((_ extract 31 0) " + rVal + ")");
    }
  }

  // Havoc callee-clobbered registers.
  for (let i = 0; i < summary.clobbers.length; i++) {
    const cl = summary.clobbers[i] as string;
    if (cl === "mem") {
      const sym = "um_" + String(st.nextSym.n);
      st.nextSym.n += 1;
      const decl = "(declare-const " + sym + " (Array (_ BitVec 64) (_ BitVec 8)))";
      st.decls.push(decl);
      chargeChars(st.termBudget, decl.length);
      st.mem = sym;
    } else if (cl === "flags" || cl === "nzcv") {
      // Flags are unconditionally havoced below.
    } else if (/^v\d+$/.test(cl)) {
      if (st.vecs !== null && st.vecs.has(cl)) {
        st.vecs.set(cl, freshArm64UndefBv(st, 128));
      }
    } else {
      const norm = arm64NormalizeReg(cl);
      if (norm === "sp" || norm === "xzr") continue;
      if (st.regs.has(norm)) {
        st.regs.set(norm, freshArm64UndefBv(st, 64));
      } else {
        return {
          ok: false,
          code: "prove-unmodeled-clobber",
          message: `callee summary clobber '${cl}' is not modeled by the AArch64 prover`,
        };
      }
    }
  }

  st.nf = freshArm64UndefBool(st);
  st.zf = freshArm64UndefBool(st);
  st.cf = freshArm64UndefBool(st);
  st.vf = freshArm64UndefBool(st);

  // Assume callee summary postconditions.
  const postCtx: LowerCtx = { ...baseCtx, curState: st, vars: preVars };
  for (let i = 0; i < summary.ensures.length; i++) {
    const ens = lowerExprChecked(summary.ensures[i] as SpecExpr, postCtx);
    if (ens === null) return { ok: false, code: "prove-lower-error", message: "cannot lower callee_summary.ensures" };
    st.path.push(ens.term);
    chargeChars(st.termBudget, ens.term.length);
  }

  // Havoc the callee's scratch stack `[curSp - minCallBytes, curSp)` while preserving caller memory outside it.
  const minCallBytes = Math.max(calleePrivBytes, 128);
  const preCallMem = st.mem;
  const nextMem = "um_" + String(st.nextSym.n);
  st.nextSym.n += 1;
  const memDecl = "(declare-const " + nextMem + " (Array (_ BitVec 64) (_ BitVec 8)))";
  st.decls.push(memDecl);
  chargeChars(st.termBudget, memDecl.length);
  const fa = "fa_" + String(baseCtx.nextQuantId.n);
  baseCtx.nextQuantId.n += 1;
  const callLo = "(bvsub " + curSp + " " + bv64Int(minCallBytes) + ")";
  const outCallWin =
    "(ite (bvuge " + curSp + " " + bv64Int(minCallBytes) + ") " +
      "(or (bvult " + fa + " " + callLo + ") (bvuge " + fa + " " + curSp + ")) " +
      "(and (bvuge " + fa + " " + curSp + ") (bvult " + fa + " " + callLo + ")))";
  let preserveGuard: string;
  if (callerPrivBytes === 0) {
    preserveGuard = "(and (bvuge " + fa + " " + curSp + ") " + outCallWin + ")";
  } else {
    const sp0 = baseCtx.entryState.regs.get("sp") as string;
    const privLo = "(bvsub " + sp0 + " " + bv64Int(callerPrivBytes) + ")";
    const outCallerBelowSp = "(or (bvult " + fa + " " + privLo + ") (bvuge " + fa + " " + curSp + "))";
    preserveGuard = "(and " + outCallWin + " " + outCallerBelowSp + ")";
  }
  const frameAx =
    "(forall ((" + fa + " (_ BitVec 64))) (=> " + preserveGuard +
    " (= (select " + nextMem + " " + fa + ") (select " + preCallMem + " " + fa + "))))";
  st.path.push(frameAx);
  chargeChars(st.termBudget, frameAx.length);
  st.mem = nextMem;
  return { ok: true };
}

function stepBranchSystem(
  st: Arm64SymState,
  ins: DecodedInsn,
  word: number,
  calleeCtx: Arm64CalleeExecCtx | null = null,
  jtCtx: Arm64SmtJumpTableCtx | null = null,
): StepOutcome {
  const op0 = bits(word, 31, 29);
  const nextOff = ins.offset + 4;

  // B (unconditional / tail call) and BL (verified callee call)
  if (op0 === 0 || op0 === 4) {
    if (ins.branchTarget === null) return unmodeled(ins);
    if (op0 === 4) {
      const summary = calleeCtx !== null ? calleeCtx.byTarget.get(ins.branchTarget) : undefined;
      if (summary === undefined || summary.tailCall === true) {
        return unmodeled(ins, "interprocedural bl calls require a verified --callee summary");
      }
      const applied = applyArm64CalleeSummary(st, summary, calleeCtx!.baseCtx, true, ins.offset, calleeCtx!.preCallSink);
      if (!applied.ok) return applied;
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
    if (calleeCtx !== null && !calleeCtx.insnMap.has(ins.branchTarget)) {
      const summary = calleeCtx.byTarget.get(ins.branchTarget);
      if (summary !== undefined && summary.tailCall === true) {
        const applied = applyArm64CalleeSummary(st, summary, calleeCtx.baseCtx, false, ins.offset, calleeCtx.preCallSink);
        if (!applied.ok) return applied;
        st.loc = { kind: "returned" };
        return { ok: true, next: [st] };
      }
    }
    st.loc = { kind: "at", offset: ins.branchTarget };
    return { ok: true, next: [st] };
  }

  // CBZ / CBNZ
  if ((op0 === 1 || op0 === 5) && bit(word, 25) === 0) {
    const sf = op0 === 5;
    const isNz = bit(word, 24) === 1;
    const rt = bits(word, 4, 0);
    const w = sf ? 64 : 32;
    if (ins.branchTarget === null) return unmodeled(ins);
    const v = readGprIdx(st, rt, sf, false);
    if (v === null) return unmodeled(ins, "forbidden register");
    const isZero = bindBool(st, "(= " + v + " " + bvZero(w) + ")");
    const takenCond = isNz ? "(not " + isZero + ")" : isZero;
    const fallCond = isNz ? isZero : "(not " + isZero + ")";
    const takenArm = ins.branchTarget === nextOff ? 0 : 1;
    const stTaken = cloneState(st);
    stTaken.path.push(takenCond);
    if (!stTaken.overApproximated) {
      stTaken.takenArms.push({ image_offset: ins.offset, arm: takenArm });
      stTaken.armPrefixes.push({
        image_offset: ins.offset,
        arm: takenArm,
        declCount: stTaken.decls.length,
        defCount: stTaken.defs.length,
        pathSnapshot: stTaken.path.slice(),
      });
    } else {
      stTaken.approxArms.push({ image_offset: ins.offset, arm: takenArm });
    }
    stTaken.loc = { kind: "at", offset: ins.branchTarget };
    const stFall = st;
    stFall.path.push(fallCond);
    if (!stFall.overApproximated) {
      stFall.takenArms.push({ image_offset: ins.offset, arm: 0 });
      stFall.armPrefixes.push({
        image_offset: ins.offset,
        arm: 0,
        declCount: stFall.decls.length,
        defCount: stFall.defs.length,
        pathSnapshot: stFall.path.slice(),
      });
    } else {
      stFall.approxArms.push({ image_offset: ins.offset, arm: 0 });
    }
    stFall.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [stFall, stTaken] };
  }

  // TBZ / TBNZ
  if ((op0 === 1 || op0 === 5) && bit(word, 25) === 1) {
    const b5 = op0 === 5 ? 1 : 0;
    const isNz = bit(word, 24) === 1;
    const b40 = bits(word, 23, 19);
    const bitNum = (b5 << 5) | b40;
    const rt = bits(word, 4, 0);
    if (ins.branchTarget === null) return unmodeled(ins);
    const v64 = readGprIdx(st, rt, true, false);
    if (v64 === null) return unmodeled(ins, "forbidden register");
    const isZeroBit = bindBool(st, "(= ((_ extract " + String(bitNum) + " " + String(bitNum) + ") " + v64 + ") #b0)");
    const takenCond = isNz ? "(not " + isZeroBit + ")" : isZeroBit;
    const fallCond = isNz ? isZeroBit : "(not " + isZeroBit + ")";
    const takenArm = ins.branchTarget === nextOff ? 0 : 1;
    const stTaken = cloneState(st);
    stTaken.path.push(takenCond);
    if (!stTaken.overApproximated) {
      stTaken.takenArms.push({ image_offset: ins.offset, arm: takenArm });
      stTaken.armPrefixes.push({
        image_offset: ins.offset,
        arm: takenArm,
        declCount: stTaken.decls.length,
        defCount: stTaken.defs.length,
        pathSnapshot: stTaken.path.slice(),
      });
    } else {
      stTaken.approxArms.push({ image_offset: ins.offset, arm: takenArm });
    }
    stTaken.loc = { kind: "at", offset: ins.branchTarget };
    const stFall = st;
    stFall.path.push(fallCond);
    if (!stFall.overApproximated) {
      stFall.takenArms.push({ image_offset: ins.offset, arm: 0 });
      stFall.armPrefixes.push({
        image_offset: ins.offset,
        arm: 0,
        declCount: stFall.decls.length,
        defCount: stFall.defs.length,
        pathSnapshot: stFall.path.slice(),
      });
    } else {
      stFall.approxArms.push({ image_offset: ins.offset, arm: 0 });
    }
    stFall.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [stFall, stTaken] };
  }

  // B.<cond>
  if (op0 === 2 && bits(word, 25, 24) === 0 && bit(word, 4) === 0) {
    const condIdx = bits(word, 3, 0);
    if (ins.branchTarget === null) return unmodeled(ins);
    const takenArm = ins.branchTarget === nextOff ? 0 : 1;
    if ((condIdx & 0xe) === 0xe) {
      if (!st.overApproximated) st.takenArms.push({ image_offset: ins.offset, arm: takenArm });
      else st.approxArms.push({ image_offset: ins.offset, arm: takenArm });
      st.loc = { kind: "at", offset: ins.branchTarget };
      return { ok: true, next: [st] };
    }
    const cExpr = bindBool(st, evalArm64CondIdx(st, condIdx));
    const stTaken = cloneState(st);
    stTaken.path.push(cExpr);
    if (!stTaken.overApproximated) {
      stTaken.takenArms.push({ image_offset: ins.offset, arm: takenArm });
      stTaken.armPrefixes.push({
        image_offset: ins.offset,
        arm: takenArm,
        declCount: stTaken.decls.length,
        defCount: stTaken.defs.length,
        pathSnapshot: stTaken.path.slice(),
      });
    } else {
      stTaken.approxArms.push({ image_offset: ins.offset, arm: takenArm });
    }
    stTaken.loc = { kind: "at", offset: ins.branchTarget };
    const stFall = st;
    stFall.path.push("(not " + cExpr + ")");
    if (!stFall.overApproximated) {
      stFall.takenArms.push({ image_offset: ins.offset, arm: 0 });
      stFall.armPrefixes.push({
        image_offset: ins.offset,
        arm: 0,
        declCount: stFall.decls.length,
        defCount: stFall.defs.length,
        pathSnapshot: stFall.path.slice(),
      });
    } else {
      stFall.approxArms.push({ image_offset: ins.offset, arm: 0 });
    }
    stFall.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [stFall, stTaken] };
  }

  // System / Hints / PAC / BTI / RET
  if (op0 === 6) {
    const bit25 = bit(word, 25);
    const bit24 = bit(word, 24);
    if (bit25 === 0 && bit24 === 1) {
      // NOP and BTI landing pads are architectural no-ops on registers/memory
      if (
        word === 0xd503201f ||
        word === 0xd503241f ||
        word === 0xd503245f ||
        word === 0xd503249f ||
        word === 0xd50324df
      ) {
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }
      // PACIASP / PACIBSP: sign x30 with opaque PAC value, remembering original x30 & sp
      if (word === 0xd503233f || word === 0xd503237f) {
        if (st.pac.key !== "none") return unmodeled(ins, "nested PAC signing is not modeled");
        const curLr = st.regs.get("x30") as string;
        const curSp = st.regs.get("sp") as string;
        const signed = freshOpaqueBv(st, 64, "pac_lr");
        st.pac = {
          key: word === 0xd503233f ? "ia" : "ib",
          signedSym: signed,
          origX30: curLr,
          origSp: curSp,
        };
        st.regs.set("x30", signed);
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }
      // AUTIASP / AUTIBSP: restore original x30 only if key, signed LR, and SP match
      if (word === 0xd50323bf || word === 0xd50323ff) {
        const wantKey = word === 0xd50323bf ? "ia" : "ib";
        if (st.pac.key !== wantKey) return unmodeled(ins, "PAC authentication without matching signing");
        const curLr = st.regs.get("x30") as string;
        const curSp = st.regs.get("sp") as string;
        const faultLr = freshOpaqueBv(st, 64, "pac_fault");
        const authOk = "(and (= " + curLr + " " + st.pac.signedSym + ") (= " + curSp + " " + st.pac.origSp + "))";
        st.regs.set("x30", bindBv(st, 64, "(ite " + authOk + " " + st.pac.origX30 + " " + faultLr + ")"));
        st.pac = { key: "none", signedSym: "", origX30: "", origSp: "" };
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }
      // XPACLRI
      if (word === 0xd50320ff) {
        const curLr = st.regs.get("x30") as string;
        const stripped = freshOpaqueBv(st, 64, "xpac_lr");
        if (st.pac.key !== "none") {
          st.regs.set("x30", bindBv(st, 64, "(ite (= " + curLr + " " + st.pac.signedSym + ") " + st.pac.origX30 + " " + stripped + ")"));
          st.pac = { key: "none", signedSym: "", origX30: "", origSp: "" };
        } else {
          st.regs.set("x30", stripped);
        }
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }
      return unmodeled(ins);
    }
    if (bit25 === 1) {
      // RETAA / RETAB
      if (word === 0xd65f0bff || word === 0xd65f0fff) {
        const wantKey = word === 0xd65f0bff ? "ia" : "ib";
        if (st.pac.key !== wantKey) return unmodeled(ins, "PAC return without matching signing");
        const curLr = st.regs.get("x30") as string;
        const curSp = st.regs.get("sp") as string;
        const faultLr = freshOpaqueBv(st, 64, "pac_fault");
        const authOk = "(and (= " + curLr + " " + st.pac.signedSym + ") (= " + curSp + " " + st.pac.origSp + "))";
        st.regs.set("x30", bindBv(st, 64, "(ite " + authOk + " " + st.pac.origX30 + " " + faultLr + ")"));
        st.pac = { key: "none", signedSym: "", origX30: "", origSp: "" };
        recordArm64RetCheck(st);
        st.loc = { kind: "returned" };
        return { ok: true, next: [st] };
      }
      // RET Xn: only x30 allowed
      const opc = bits(word, 24, 21);
      const op2 = bits(word, 20, 16);
      const op3 = bits(word, 15, 10);
      const rn = bits(word, 9, 5);
      const op4 = bits(word, 4, 0);
      if (opc === 2 && op2 === 31 && op3 === 0 && op4 === 0 && rn === 30) {
        if (st.pac.key !== "none") return unmodeled(ins, "ret executed while x30 is PAC-signed");
        recordArm64RetCheck(st);
        st.loc = { kind: "returned" };
        return { ok: true, next: [st] };
      }
      // BR Xn: certified constant jump-table bounded dispatch (exact target-VA guard + exhaustiveness VC)
      if (opc === 0 && op2 === 31 && op3 === 0 && op4 === 0) {
        const tbl = jtCtx?.tablesByJmpOffset.get(ins.offset);
        if (jtCtx === null || tbl === undefined) {
          return unmodeled(ins, "indirect branch requires a certified constant jump table");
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
        if (uniqueTargets.length === 0 || uniqueTargets.length > MAX_ARM64_JT_ARMS) {
          return unmodeled(ins, "indirect branch target count exceeds bounded SMT dispatch limit");
        }
        const rawTgt = readGprIdx(st, rn, true, false);
        if (rawTgt === null) return unmodeled(ins, "forbidden register");
        const tgtBv = bindBv(st, 64, rawTgt);
        const allowedVas: string[] = [];
        for (let k = 0; k < uniqueTargets.length; k++) {
          allowedVas.push(arm64RelocVaExpr(jtCtx.codeVa + (uniqueTargets[k] as number), jtCtx.isPie));
        }
        st.jumpTableChecks.push({
          jmpOffset: ins.offset,
          targetBv: tgtBv,
          allowedTargetVas: allowedVas,
          declCount: st.decls.length,
          defCount: st.defs.length,
          roLemmaCount: st.rodataLemmas.length,
          pathSnapshot: st.path.slice(),
        });
        const nextStates: Arm64SymState[] = [];
        for (let k = 0; k < uniqueTargets.length; k++) {
          const targetOff = uniqueTargets[k] as number;
          const arm = cloneState(st);
          arm.path.push("(= " + tgtBv + " " + (allowedVas[k] as string) + ")");
          arm.loc = { kind: "at", offset: targetOff };
          nextStates.push(arm);
        }
        return { ok: true, next: nextStates };
      }
      return unmodeled(ins);
    }
  }

  return unmodeled(ins);
}

function stepLoadStore(st: Arm64SymState, ins: DecodedInsn, word: number, codeBytes: readonly number[]): StepOutcome {
  const nextOff = ins.offset + 4;
  const vBit = bit(word, 26);

  // Advanced SIMD LD1 / ST1 multiple structures (1..4 regs, base or post-index)
  if (bit(word, 31) === 0 && bits(word, 29, 24) === 0x0c && bit(word, 21) === 0) {
    const qBit = bit(word, 30);
    const isPost = bit(word, 23) === 1;
    const isLoad = bit(word, 22) === 1;
    const rm = bits(word, 20, 16);
    if (!isPost && rm !== 0) return unmodeled(ins);
    const opcode = bits(word, 15, 12);
    const nregs = opcode === 7 ? 1 : opcode === 10 ? 2 : opcode === 6 ? 3 : opcode === 2 ? 4 : 0;
    if (nregs === 0) return unmodeled(ins);
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const baseVal = readGprIdx(st, rn, true, true);
    if (baseVal === null) return unmodeled(ins, "forbidden register");
    if (rn === 31) recordArm64SpAlign(st, baseVal);
    const bytesPerReg = qBit === 1 ? 16 : 8;
    const bitW = bytesPerReg * 8;
    for (let i = 0; i < nregs; i++) {
      const addr = i === 0 ? baseVal : bindBv(st, 64, "(bvadd " + baseVal + " " + bv64Int(i * bytesPerReg) + ")");
      const vIdx = (rt + i) & 31;
      if (isLoad) {
        const loaded = bindBv(st, bitW, loadMemTracked(st, st.mem, addr, bytesPerReg));
        if (!writeVecNarrowIdx(st, vIdx, loaded, bitW)) return unmodeled(ins);
      } else {
        const rv = readVecIdx(st, vIdx);
        if (rv === null) return unmodeled(ins);
        const sv = bitW === 128 ? rv : "((_ extract 63 0) " + rv + ")";
        st.mem = storeMem(st, st.mem, addr, sv, bytesPerReg);
      }
    }
    if (isPost) {
      let delta: string;
      if (rm === 31) {
        delta = bv64Int(nregs * bytesPerReg);
      } else {
        const rmVal = readGprIdx(st, rm, true, false);
        if (rmVal === null) return unmodeled(ins, "forbidden register");
        delta = rmVal;
      }
      const nextBase = bindBv(st, 64, "(bvadd " + baseVal + " " + delta + ")");
      if (!writeGprIdx(st, rn, nextBase, true, true)) return unmodeled(ins, "forbidden register");
    }
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Advanced SIMD LD1R (single structure replicate, base or post-index)
  if (
    bit(word, 31) === 0 &&
    bits(word, 29, 24) === 0x0d &&
    bit(word, 22) === 1 &&
    bit(word, 21) === 0 &&
    bits(word, 15, 12) === 0x0c
  ) {
    const qBit = bit(word, 30);
    const isPost = bit(word, 23) === 1;
    const rm = bits(word, 20, 16);
    if (!isPost && rm !== 0) return unmodeled(ins);
    const size = bits(word, 11, 10);
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const baseVal = readGprIdx(st, rn, true, true);
    if (baseVal === null) return unmodeled(ins, "forbidden register");
    if (rn === 31) recordArm64SpAlign(st, baseVal);
    const elemBytes = 1 << size;
    const elemBits = elemBytes * 8;
    const totalBits = qBit === 1 ? 128 : 64;
    const numLanes = totalBits / elemBits;
    const lane = bindBv(st, elemBits, loadMemTracked(st, st.mem, baseVal, elemBytes));
    const lanes: string[] = [];
    for (let i = 0; i < numLanes; i++) lanes.push(lane);
    if (!writeVecIdx(st, rt, concatLanes(lanes, totalBits))) return unmodeled(ins);
    if (isPost) {
      let delta: string;
      if (rm === 31) {
        delta = bv64Int(elemBytes);
      } else {
        const rmVal = readGprIdx(st, rm, true, false);
        if (rmVal === null) return unmodeled(ins, "forbidden register");
        delta = rmVal;
      }
      const nextBase = bindBv(st, 64, "(bvadd " + baseVal + " " + delta + ")");
      if (!writeGprIdx(st, rn, nextBase, true, true)) return unmodeled(ins, "forbidden register");
    }
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // PC-relative literal load
  if (bits(word, 29, 27) === 3 && bits(word, 25, 24) === 0) {
    const opc = bits(word, 31, 30);
    const imm19 = bits(word, 23, 5);
    const rt = bits(word, 4, 0);
    const targetDisp = ins.offset + signExtend(imm19, 19) * 4;
    if (vBit === 0) {
      if (opc === 3) return unmodeled(ins);
      const width = opc === 1 ? 8 : 4;
      const lit = readCodeLiteralLe(codeBytes, targetDisp, width);
      if (lit === null) return unmodeled(ins, "literal load targets bytes outside routine slice");
      if (opc === 0) {
        if (!writeGprIdx(st, rt, lit, false, false)) return unmodeled(ins, "forbidden register");
      } else if (opc === 1) {
        if (!writeGprIdx(st, rt, lit, true, false)) return unmodeled(ins, "forbidden register");
      } else {
        const sx = bindBv(st, 64, "((_ sign_extend 32) " + lit + ")");
        if (!writeGprIdx(st, rt, sx, true, false)) return unmodeled(ins, "forbidden register");
      }
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
    if (opc === 3) return unmodeled(ins);
    const accessBytes = opc === 0 ? 4 : opc === 1 ? 8 : 16;
    const lit = readCodeLiteralLe(codeBytes, targetDisp, accessBytes);
    if (lit === null) return unmodeled(ins, "SIMD literal load targets bytes outside routine slice");
    if (!writeVecNarrowIdx(st, rt, lit, accessBytes * 8)) return unmodeled(ins);
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Load/Store Pair: LDP / STP / LDPSW (scalar & vector)
  if (bits(word, 29, 27) === 5) {
    const mode = bits(word, 25, 23);
    if (mode !== 1 && mode !== 2 && mode !== 3) return unmodeled(ins);
    const opc = bits(word, 31, 30);
    const isLoad = bit(word, 22) === 1;
    const imm7 = bits(word, 21, 15);
    const rt2 = bits(word, 14, 10);
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const wback = mode === 1 || mode === 3;
    const baseVal = readGprIdx(st, rn, true, true);
    if (baseVal === null) return unmodeled(ins, "forbidden register");
    if (rn === 31) recordArm64SpAlign(st, baseVal);
    const accessBytes = vBit === 0 ? (opc === 2 ? 8 : 4) : (opc === 0 ? 4 : opc === 1 ? 8 : 16);
    const immOffset = signExtend(imm7, 7) * accessBytes;
    const offBv = bv64Int(immOffset);
    const wbAddr = immOffset === 0 ? baseVal : bindBv(st, 64, "(bvadd " + baseVal + " " + offBv + ")");
    const addr1 = mode === 1 ? baseVal : wbAddr;
    const addr2 = bindBv(st, 64, "(bvadd " + addr1 + " " + bv64Int(accessBytes) + ")");

    if (vBit === 0) {
      if (isLoad) {
        if (opc === 0) {
          const v1 = bindBv(st, 32, loadMemTracked(st, st.mem, addr1, 4));
          const v2 = bindBv(st, 32, loadMemTracked(st, st.mem, addr2, 4));
          if (!writeGprIdx(st, rt, v1, false, false) || !writeGprIdx(st, rt2, v2, false, false)) return unmodeled(ins);
        } else if (opc === 1) {
          const v1 = bindBv(st, 64, "((_ sign_extend 32) " + loadMemTracked(st, st.mem, addr1, 4) + ")");
          const v2 = bindBv(st, 64, "((_ sign_extend 32) " + loadMemTracked(st, st.mem, addr2, 4) + ")");
          if (!writeGprIdx(st, rt, v1, true, false) || !writeGprIdx(st, rt2, v2, true, false)) return unmodeled(ins);
        } else if (opc === 2) {
          const v1 = bindBv(st, 64, loadMemTracked(st, st.mem, addr1, 8));
          const v2 = bindBv(st, 64, loadMemTracked(st, st.mem, addr2, 8));
          if (!writeGprIdx(st, rt, v1, true, false) || !writeGprIdx(st, rt2, v2, true, false)) return unmodeled(ins);
        } else {
          return unmodeled(ins);
        }
      } else {
        const is64 = opc === 2;
        if (opc !== 0 && opc !== 2) return unmodeled(ins);
        const s1 = readGprIdx(st, rt, is64, false);
        const s2 = readGprIdx(st, rt2, is64, false);
        if (s1 === null || s2 === null) return unmodeled(ins, "forbidden register");
        st.mem = storeMem(st, st.mem, addr1, s1, accessBytes);
        st.mem = storeMem(st, st.mem, addr2, s2, accessBytes);
      }
    } else {
      const bitW = accessBytes * 8;
      if (isLoad) {
        const v1 = bindBv(st, bitW, loadMemTracked(st, st.mem, addr1, accessBytes));
        const v2 = bindBv(st, bitW, loadMemTracked(st, st.mem, addr2, accessBytes));
        if (!writeVecNarrowIdx(st, rt, v1, bitW) || !writeVecNarrowIdx(st, rt2, v2, bitW)) return unmodeled(ins);
      } else {
        const r1 = readVecIdx(st, rt);
        const r2 = readVecIdx(st, rt2);
        if (r1 === null || r2 === null) return unmodeled(ins);
        const s1 = bitW === 128 ? r1 : "((_ extract " + String(bitW - 1) + " 0) " + r1 + ")";
        const s2 = bitW === 128 ? r2 : "((_ extract " + String(bitW - 1) + " 0) " + r2 + ")";
        st.mem = storeMem(st, st.mem, addr1, s1, accessBytes);
        st.mem = storeMem(st, st.mem, addr2, s2, accessBytes);
      }
    }

    if (wback) {
      if (!writeGprIdx(st, rn, wbAddr, true, true)) return unmodeled(ins);
    }
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Load/Store Single Register (unsigned imm, unscaled, pre/post-index, register offset)
  if (bits(word, 29, 27) === 7) {
    const size = bits(word, 31, 30);
    const opc = bits(word, 23, 22);
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const baseVal = readGprIdx(st, rn, true, true);
    if (baseVal === null) return unmodeled(ins, "forbidden register");
    if (rn === 31) recordArm64SpAlign(st, baseVal);
    const scaleLog = vBit === 1 && opc >= 2 ? 4 : size;
    if (vBit === 1 && opc >= 2 && size !== 0) return unmodeled(ins);
    const accessBytes = 1 << scaleLog;

    let addr: string;
    let wback = false;
    let wbAddr = baseVal;

    if (bit(word, 24) === 1) {
      // Unsigned immediate
      const disp = bits(word, 21, 10) * accessBytes;
      addr = disp === 0 ? baseVal : bindBv(st, 64, "(bvadd " + baseVal + " " + bv64Int(disp) + ")");
    } else if (bit(word, 21) === 0) {
      const mode = bits(word, 11, 10);
      if (mode === 2) return unmodeled(ins);
      const simm9 = signExtend(bits(word, 20, 12), 9);
      wbAddr = simm9 === 0 ? baseVal : bindBv(st, 64, "(bvadd " + baseVal + " " + bv64Int(simm9) + ")");
      if (mode === 0) {
        addr = wbAddr;
      } else if (mode === 1) {
        addr = baseVal;
        wback = true;
      } else {
        addr = wbAddr;
        wback = true;
      }
    } else if (bit(word, 21) === 1 && bits(word, 11, 10) === 2) {
      // Register offset
      const rm = bits(word, 20, 16);
      const option = bits(word, 15, 13);
      const sFlag = bit(word, 12);
      if (option !== 2 && option !== 3 && option !== 6 && option !== 7) return unmodeled(ins);
      const rm64 = readGprIdx(st, rm, true, false);
      if (rm64 === null) return unmodeled(ins, "forbidden register");
      const extOff = applyExtendReg(rm64, option, sFlag === 1 ? scaleLog : 0, 64);
      addr = bindBv(st, 64, "(bvadd " + baseVal + " " + extOff + ")");
    } else {
      return unmodeled(ins);
    }

    if (vBit === 0) {
      if (opc === 0) {
        // Store
        const is64 = size === 3;
        const src = readGprIdx(st, rt, is64, false);
        if (src === null) return unmodeled(ins, "forbidden register");
        const storeVal =
          accessBytes === 8 || accessBytes === 4
            ? src
            : "((_ extract " + String(accessBytes * 8 - 1) + " 0) " + src + ")";
        st.mem = storeMem(st, st.mem, addr, storeVal, accessBytes);
      } else {
        // Load: opc=1 unsigned, opc=2 sign-extend to 64, opc=3 sign-extend to 32
        const raw = loadMemTracked(st, st.mem, addr, accessBytes);
        const memBits = accessBytes * 8;
        if (opc === 1) {
          if (size === 3) {
            if (!writeGprIdx(st, rt, bindBv(st, 64, raw), true, false)) return unmodeled(ins);
          } else if (size === 2) {
            if (!writeGprIdx(st, rt, bindBv(st, 32, raw), false, false)) return unmodeled(ins);
          } else {
            const zext = bindBv(st, 32, "((_ zero_extend " + String(32 - memBits) + ") " + raw + ")");
            if (!writeGprIdx(st, rt, zext, false, false)) return unmodeled(ins);
          }
        } else if (opc === 2) {
          if (size === 3) return unmodeled(ins);
          const sext64 = bindBv(st, 64, "((_ sign_extend " + String(64 - memBits) + ") " + raw + ")");
          if (!writeGprIdx(st, rt, sext64, true, false)) return unmodeled(ins);
        } else if (opc === 3) {
          if (size >= 2) return unmodeled(ins);
          const sext32 = bindBv(st, 32, "((_ sign_extend " + String(32 - memBits) + ") " + raw + ")");
          if (!writeGprIdx(st, rt, sext32, false, false)) return unmodeled(ins);
        } else {
          return unmodeled(ins);
        }
      }
    } else {
      const isLoad = (opc & 1) !== 0;
      const bitW = accessBytes * 8;
      if (isLoad) {
        const raw = bindBv(st, bitW, loadMemTracked(st, st.mem, addr, accessBytes));
        if (!writeVecNarrowIdx(st, rt, raw, bitW)) return unmodeled(ins);
      } else {
        const rv = readVecIdx(st, rt);
        if (rv === null) return unmodeled(ins);
        const sVal = bitW === 128 ? rv : "((_ extract " + String(bitW - 1) + " 0) " + rv + ")";
        st.mem = storeMem(st, st.mem, addr, sVal, accessBytes);
      }
    }

    if (wback) {
      if (!writeGprIdx(st, rn, wbAddr, true, true)) return unmodeled(ins);
    }
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  return unmodeled(ins);
}

function stepDataProcReg(st: Arm64SymState, ins: DecodedInsn, word: number): StepOutcome {
  const sf = bit(word, 31) === 1;
  const w = sf ? 64 : 32;
  const bit28 = bit(word, 28);
  const bit24 = bit(word, 24);
  const rm = bits(word, 20, 16);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);
  const nextOff = ins.offset + 4;

  // Logical (shifted register): bit28 = 0, bit24 = 0
  if (bit28 === 0 && bit24 === 0) {
    const opc = bits(word, 30, 29);
    const shift = bits(word, 23, 22);
    const invert = bit(word, 21) === 1;
    const imm6 = bits(word, 15, 10);
    if (!sf && imm6 >= 32) return unmodeled(ins);
    const a = readGprIdx(st, rn, sf, false);
    const bRaw = readGprIdx(st, rm, sf, false);
    if (a === null || bRaw === null) return unmodeled(ins, "forbidden register");
    let b = applyConstShift(bRaw, shift, imm6, w);
    if (invert) b = "(bvnot " + b + ")";
    let res: string;
    if (opc === 0 || opc === 3) {
      res = bindBv(st, w, "(bvand " + a + " " + b + ")");
    } else if (opc === 1) {
      res = rn === 31 ? bindBv(st, w, b) : bindBv(st, w, "(bvor " + a + " " + b + ")");
    } else {
      res = bindBv(st, w, "(bvxor " + a + " " + b + ")");
    }
    if (opc === 3) setLogicalFlags(st, res, w);
    if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Add/Subtract (shifted register): bit28 = 0, bit24 = 1, bit21 = 0
  if (bit28 === 0 && bit24 === 1 && bit(word, 21) === 0) {
    const isSub = bit(word, 30) === 1;
    const setFlags = bit(word, 29) === 1;
    const shift = bits(word, 23, 22);
    const imm6 = bits(word, 15, 10);
    if (shift === 3 || (!sf && imm6 >= 32)) return unmodeled(ins);
    const a = readGprIdx(st, rn, sf, false);
    const bRaw = readGprIdx(st, rm, sf, false);
    if (a === null || bRaw === null) return unmodeled(ins, "forbidden register");
    const b = bindBv(st, w, applyConstShift(bRaw, shift, imm6, w));
    const res = bindBv(st, w, (isSub ? "(bvsub " : "(bvadd ") + a + " " + b + ")");
    if (setFlags) setAddSubFlags(st, a, b, res, isSub, w);
    if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Add/Subtract (extended register): bit28 = 0, bit24 = 1, bit21 = 1
  if (bit28 === 0 && bit24 === 1 && bit(word, 21) === 1) {
    if (bits(word, 23, 22) !== 0) return unmodeled(ins);
    const isSub = bit(word, 30) === 1;
    const setFlags = bit(word, 29) === 1;
    const option = bits(word, 15, 13);
    const imm3 = bits(word, 12, 10);
    if (imm3 > 4) return unmodeled(ins);
    const a = readGprIdx(st, rn, sf, true);
    const rm64 = readGprIdx(st, rm, true, false);
    if (a === null || rm64 === null) return unmodeled(ins, "forbidden register");
    const b = bindBv(st, w, applyExtendReg(rm64, option, imm3, w));
    const res = bindBv(st, w, (isSub ? "(bvsub " : "(bvadd ") + a + " " + b + ")");
    if (setFlags) setAddSubFlags(st, a, b, res, isSub, w);
    if (!writeGprIdx(st, rd, res, sf, !setFlags)) return unmodeled(ins, "forbidden register");
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  if (bit28 === 1 && bit24 === 0) {
    const sub = bits(word, 23, 21);

    // Add/Subtract with carry: ADC / ADCS / SBC / SBCS / NGC / NGCS
    if (sub === 0) {
      if (bits(word, 15, 10) !== 0) return unmodeled(ins);
      const isSub = bit(word, 30) === 1;
      const setFlags = bit(word, 29) === 1;
      const a = readGprIdx(st, rn, sf, false);
      const bRaw = readGprIdx(st, rm, sf, false);
      if (a === null || bRaw === null) return unmodeled(ins, "forbidden register");
      const bEff = isSub ? "(bvnot " + bRaw + ")" : bRaw;
      const res = computeAddWithCarry(st, a, bEff, st.cf, w, setFlags);
      if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Conditional compare: CCMN / CCMP (register & immediate)
    if (sub === 2) {
      if (bit(word, 29) !== 1 || bit(word, 10) !== 0 || bit(word, 4) !== 0) return unmodeled(ins);
      const isSub = bit(word, 30) === 1;
      const isImm = bit(word, 11) === 1;
      const condIdx = bits(word, 15, 12);
      const nzcvImm = bits(word, 3, 0);
      const a = readGprIdx(st, rn, sf, false);
      if (a === null) return unmodeled(ins, "forbidden register");
      const b = isImm ? bvLit(rm, w) : readGprIdx(st, rm, sf, false);
      if (b === null) return unmodeled(ins, "forbidden register");
      const condBool = bindBool(st, evalArm64CondIdx(st, condIdx));
      const res = bindBv(st, w, (isSub ? "(bvsub " : "(bvadd ") + a + " " + b + ")");
      const top = String(w - 1);
      const signA = "((_ extract " + top + " " + top + ") " + a + ")";
      const signB = "((_ extract " + top + " " + top + ") " + b + ")";
      const signR = "((_ extract " + top + " " + top + ") " + res + ")";
      const cmpN = "(= " + signR + " #b1)";
      const cmpZ = "(= " + res + " " + bvZero(w) + ")";
      const cmpC = isSub ? "(bvuge " + a + " " + b + ")" : "(bvult " + res + " " + a + ")";
      const cmpV = isSub
        ? "(and (not (= " + signA + " " + signB + ")) (not (= " + signR + " " + signA + ")))"
        : "(and (= " + signA + " " + signB + ") (not (= " + signR + " " + signA + ")))";
      const immN = (nzcvImm & 8) !== 0 ? "true" : "false";
      const immZ = (nzcvImm & 4) !== 0 ? "true" : "false";
      const immC = (nzcvImm & 2) !== 0 ? "true" : "false";
      const immV = (nzcvImm & 1) !== 0 ? "true" : "false";
      st.nf = bindBool(st, "(ite " + condBool + " " + cmpN + " " + immN + ")");
      st.zf = bindBool(st, "(ite " + condBool + " " + cmpZ + " " + immZ + ")");
      st.cf = bindBool(st, "(ite " + condBool + " " + cmpC + " " + immC + ")");
      st.vf = bindBool(st, "(ite " + condBool + " " + cmpV + " " + immV + ")");
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Conditional select: CSEL / CSINC / CSINV / CSNEG (and CSET/CSETM/CINC/CINV/CNEG)
    if (sub === 4) {
      if (bit(word, 29) !== 0 || bit(word, 11) !== 0) return unmodeled(ins);
      const op = bit(word, 30);
      const op2 = bit(word, 10);
      const condIdx = bits(word, 15, 12);
      const nVal = readGprIdx(st, rn, sf, false);
      const mVal = readGprIdx(st, rm, sf, false);
      if (nVal === null || mVal === null) return unmodeled(ins, "forbidden register");
      const condBool = bindBool(st, evalArm64CondIdx(st, condIdx));
      let elseVal = op === 1 ? "(bvnot " + mVal + ")" : mVal;
      if (op2 === 1) elseVal = "(bvadd " + elseVal + " " + bvLit(1, w) + ")";
      const res = bindBv(st, w, "(ite " + condBool + " " + nVal + " " + elseVal + ")");
      if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Data-processing 2-source & 1-source
    if (sub === 6) {
      if (bit(word, 29) !== 0) return unmodeled(ins);
      const is1Src = bit(word, 30) === 1;
      const opcode = bits(word, 15, 10);
      const a = readGprIdx(st, rn, sf, false);
      if (a === null) return unmodeled(ins, "forbidden register");
      if (!is1Src) {
        const b = readGprIdx(st, rm, sf, false);
        if (b === null) return unmodeled(ins, "forbidden register");
        let res: string;
        if (opcode === 2) {
          // UDIV: div-by-zero returns 0
          res = bindBv(st, w, "(ite (= " + b + " " + bvZero(w) + ") " + bvZero(w) + " (bvudiv " + a + " " + b + "))");
        } else if (opcode === 3) {
          // SDIV: div-by-zero returns 0, INT_MIN / -1 returns INT_MIN
          const intMin = sf ? "#x8000000000000000" : "#x80000000";
          const allOnes = bvAllOnes(w);
          res = bindBv(
            st,
            w,
            "(ite (= " + b + " " + bvZero(w) + ") " + bvZero(w) +
              " (ite (and (= " + a + " " + intMin + ") (= " + b + " " + allOnes + ")) " + intMin +
              " (bvsdiv " + a + " " + b + ")))",
          );
        } else if (opcode >= 8 && opcode <= 11) {
          const amt = bindBv(st, w, "(bvand " + b + " " + bvLit(w - 1, w) + ")");
          if (opcode === 8) res = bindBv(st, w, "(bvshl " + a + " " + amt + ")");
          else if (opcode === 9) res = bindBv(st, w, "(bvlshr " + a + " " + amt + ")");
          else if (opcode === 10) res = bindBv(st, w, "(bvashr " + a + " " + amt + ")");
          else {
            const invAmt = "(bvsub " + bvLit(w, w) + " " + amt + ")";
            res = bindBv(st, w, "(ite (= " + amt + " " + bvZero(w) + ") " + a + " (bvor (bvlshr " + a + " " + amt + ") (bvshl " + a + " " + invAmt + ")))");
          }
        } else {
          return unmodeled(ins);
        }
        if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }

      // Data-processing 1-source
      if (bits(word, 20, 16) !== 0) return unmodeled(ins);
      let res: string;
      if (opcode === 0) res = buildRbit(st, a, w);
      else if (opcode === 1) res = bindBv(st, w, buildRevBytes(a, w, 2));
      else if (opcode === 2) res = bindBv(st, w, buildRevBytes(a, w, 4));
      else if (opcode === 3 && sf) res = bindBv(st, 64, buildRevBytes(a, 64, 8));
      else if (opcode === 4) res = buildClz(st, a, w);
      else if (opcode === 5) res = buildCls(st, a, w);
      else return unmodeled(ins);
      if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
  }

  // Data-processing 3-source: MADD / MSUB / SMADDL / SMSUBL / UMADDL / UMSUBL / SMULH / UMULH
  if (bit28 === 1 && bit24 === 1) {
    if (bits(word, 30, 29) !== 0) return unmodeled(ins);
    const op31 = bits(word, 23, 21);
    const o0 = bit(word, 15);
    const ra = bits(word, 14, 10);

    if (op31 === 0) {
      const nVal = readGprIdx(st, rn, sf, false);
      const mVal = readGprIdx(st, rm, sf, false);
      const aVal = readGprIdx(st, ra, sf, false);
      if (nVal === null || mVal === null || aVal === null) return unmodeled(ins, "forbidden register");
      const prod = bindBv(st, w, "(bvmul " + nVal + " " + mVal + ")");
      const res =
        ra === 31 && o0 === 0
          ? prod
          : bindBv(st, w, (o0 === 0 ? "(bvadd " : "(bvsub ") + aVal + " " + prod + ")");
      if (!writeGprIdx(st, rd, res, sf, false)) return unmodeled(ins, "forbidden register");
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
    if (sf && (op31 === 1 || op31 === 5)) {
      const unsigned = op31 === 5;
      const n32 = readGprIdx(st, rn, false, false);
      const m32 = readGprIdx(st, rm, false, false);
      const a64 = readGprIdx(st, ra, true, false);
      if (n32 === null || m32 === null || a64 === null) return unmodeled(ins, "forbidden register");
      const extOp = unsigned ? "zero_extend" : "sign_extend";
      const prod = bindBv(st, 64, "(bvmul ((_ " + extOp + " 32) " + n32 + ") ((_ " + extOp + " 32) " + m32 + "))");
      const res =
        ra === 31 && o0 === 0
          ? prod
          : bindBv(st, 64, (o0 === 0 ? "(bvadd " : "(bvsub ") + a64 + " " + prod + ")");
      if (!writeGprIdx(st, rd, res, true, false)) return unmodeled(ins, "forbidden register");
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
    if (sf && (op31 === 2 || op31 === 6) && o0 === 0 && ra === 31) {
      const unsigned = op31 === 6;
      const n64 = readGprIdx(st, rn, true, false);
      const m64 = readGprIdx(st, rm, true, false);
      if (n64 === null || m64 === null) return unmodeled(ins, "forbidden register");
      const extOp = unsigned ? "zero_extend" : "sign_extend";
      const res = bindBv(
        st,
        64,
        "((_ extract 127 64) (bvmul ((_ " + extOp + " 64) " + n64 + ") ((_ " + extOp + " 64) " + m64 + ")))",
      );
      if (!writeGprIdx(st, rd, res, true, false)) return unmodeled(ins, "forbidden register");
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
  }

  return unmodeled(ins);
}

function extractLane(vec128: string, laneIdx: number, laneBits: number): string {
  const lo = laneIdx * laneBits;
  const hi = lo + laneBits - 1;
  return "((_ extract " + String(hi) + " " + String(lo) + ") " + vec128 + ")";
}

function concatLanesRaw(lanes: readonly string[]): string {
  // SMT concat is MSB-first: lane[N-1] .. lane[0]
  const rev: string[] = [];
  for (let i = lanes.length - 1; i >= 0; i--) rev.push(lanes[i] as string);
  return rev.length === 1 ? (rev[0] as string) : "(concat " + rev.join(" ") + ")";
}

function concatLanes(lanes: readonly string[], totalBits: number): string {
  const body = concatLanesRaw(lanes);
  if (totalBits === 128) return body;
  return "(concat " + bvZero(128 - totalBits) + " " + body + ")";
}

function replaceLane128(vec128: string, laneIdx: number, laneBits: number, newVal: string): string {
  const lanes = 128 / laneBits;
  const parts: string[] = [];
  for (let i = 0; i < lanes; i++) {
    parts.push(i === laneIdx ? newVal : extractLane(vec128, i, laneBits));
  }
  return concatLanes(parts, 128);
}

function buildPopcnt8(byteExpr: string): string {
  const terms: string[] = [];
  for (let b = 0; b < 8; b++) {
    terms.push("((_ zero_extend 7) ((_ extract " + String(b) + " " + String(b) + ") " + byteExpr + "))");
  }
  let acc = terms[0] as string;
  for (let i = 1; i < terms.length; i++) {
    acc = "(bvadd " + acc + " " + (terms[i] as string) + ")";
  }
  return acc;
}

function buildSatAddSub(a: string, b: string, laneBits: number, isSub: boolean, unsigned: boolean): string {
  const extOp = unsigned ? "zero_extend" : "sign_extend";
  const aw = "((_ " + extOp + " 1) " + a + ")";
  const bw = "((_ " + extOp + " 1) " + b + ")";
  const wide = (isSub ? "(bvsub " : "(bvadd ") + aw + " " + bw + ")";
  const trunc = "((_ extract " + String(laneBits - 1) + " 0) " + wide + ")";
  if (unsigned) {
    const hiBit = "((_ extract " + String(laneBits) + " " + String(laneBits) + ") " + wide + ")";
    const satVal = isSub ? bvZero(laneBits) : bvAllOnes(laneBits);
    return "(ite (= " + hiBit + " #b1) " + satVal + " " + trunc + ")";
  }
  // Signed saturation: overflow iff top two bits of (laneBits+1)-bit result differ
  const bTop = "((_ extract " + String(laneBits) + " " + String(laneBits) + ") " + wide + ")";
  const bNext = "((_ extract " + String(laneBits - 1) + " " + String(laneBits - 1) + ") " + wide + ")";
  const sMax = "(concat #b0 " + bvAllOnes(laneBits - 1) + ")";
  const sMin = "(concat #b1 " + bvZero(laneBits - 1) + ")";
  return "(ite (= " + bTop + " " + bNext + ") " + trunc + " (ite (= " + bTop + " #b0) " + sMax + " " + sMin + "))";
}

function expandNeonModImm(op: number, cmode: number, imm8: number, qBit: number): { kind: "mov" | "orr" | "bic"; val128: string } | null {
  const bytes = new Uint8Array(16);
  const totalBytes = qBit === 1 ? 16 : 8;
  let kind: "mov" | "orr" | "bic" = "mov";

  if (cmode === 15) {
    // Arm DDI 0487 `AdvSIMDExpandImm`:
    //   op=0 -> f32 vector immediate (2s if Q=0 [upper 64 zeroed], 4s if Q=1)
    //   op=1, Q=1 -> f64 vector immediate (2d); op=1, Q=0 is UNDEFINED (fail closed)
    if (op === 0) {
      const val = expandArm64FpImm32(imm8);
      for (let i = 0; i < totalBytes; i += 4) {
        bytes[i] = val & 0xff;
        bytes[i + 1] = (val >>> 8) & 0xff;
        bytes[i + 2] = (val >>> 16) & 0xff;
        bytes[i + 3] = (val >>> 24) & 0xff;
      }
    } else {
      if (qBit === 0) return null;
      const hi = expandArm64FpImm64Hi(imm8);
      for (let i = 0; i < 16; i += 8) {
        bytes[i] = 0;
        bytes[i + 1] = 0;
        bytes[i + 2] = 0;
        bytes[i + 3] = 0;
        bytes[i + 4] = hi & 0xff;
        bytes[i + 5] = (hi >>> 8) & 0xff;
        bytes[i + 6] = (hi >>> 16) & 0xff;
        bytes[i + 7] = (hi >>> 24) & 0xff;
      }
    }
  } else if (cmode <= 7) {
    const shift = ((cmode >>> 1) & 3) * 8;
    const isBitwise = (cmode & 1) === 1;
    let val = (imm8 << shift) >>> 0;
    if (op === 1) {
      if (isBitwise) {
        kind = "bic";
      } else {
        kind = "mov";
        val = (~val) >>> 0;
      }
    } else {
      kind = isBitwise ? "orr" : "mov";
    }
    for (let i = 0; i < totalBytes; i += 4) {
      bytes[i] = val & 0xff;
      bytes[i + 1] = (val >>> 8) & 0xff;
      bytes[i + 2] = (val >>> 16) & 0xff;
      bytes[i + 3] = (val >>> 24) & 0xff;
    }
  } else if (cmode <= 11) {
    const shift = ((cmode >>> 1) & 1) * 8;
    const isBitwise = (cmode & 1) === 1;
    let val = ((imm8 << shift) & 0xffff) >>> 0;
    if (op === 1) {
      if (isBitwise) {
        kind = "bic";
      } else {
        kind = "mov";
        val = (~val) & 0xffff;
      }
    } else {
      kind = isBitwise ? "orr" : "mov";
    }
    for (let i = 0; i < totalBytes; i += 2) {
      bytes[i] = val & 0xff;
      bytes[i + 1] = (val >>> 8) & 0xff;
    }
  } else if (cmode === 12 || cmode === 13) {
    let val = cmode === 12 ? (((imm8 << 8) | 0xff) >>> 0) : (((imm8 << 16) | 0xffff) >>> 0);
    if (op === 1) val = (~val) >>> 0;
    for (let i = 0; i < totalBytes; i += 4) {
      bytes[i] = val & 0xff;
      bytes[i + 1] = (val >>> 8) & 0xff;
      bytes[i + 2] = (val >>> 16) & 0xff;
      bytes[i + 3] = (val >>> 24) & 0xff;
    }
  } else if (cmode === 14) {
    if (op === 0) {
      for (let i = 0; i < totalBytes; i++) bytes[i] = imm8 & 0xff;
    } else {
      for (let b = 0; b < 8; b++) {
        const v = ((imm8 >>> b) & 1) !== 0 ? 0xff : 0x00;
        bytes[b] = v;
        if (qBit === 1) bytes[b + 8] = v;
      }
    }
  } else {
    return null;
  }

  let w0 = 0;
  let w1 = 0;
  let w2 = 0;
  let w3 = 0;
  w0 = ((bytes[0] as number) | ((bytes[1] as number) << 8) | ((bytes[2] as number) << 16) | ((bytes[3] as number) << 24)) >>> 0;
  w1 = ((bytes[4] as number) | ((bytes[5] as number) << 8) | ((bytes[6] as number) << 16) | ((bytes[7] as number) << 24)) >>> 0;
  w2 = ((bytes[8] as number) | ((bytes[9] as number) << 8) | ((bytes[10] as number) << 16) | ((bytes[11] as number) << 24)) >>> 0;
  w3 = ((bytes[12] as number) | ((bytes[13] as number) << 8) | ((bytes[14] as number) << 16) | ((bytes[15] as number) << 24)) >>> 0;
  return { kind, val128: bv128Hex(w0, w1, w2, w3) };
}

const ARM64_COND_NAME_TO_IDX: Record<string, number> = {
  eq: 0, ne: 1, cs: 2, hs: 2, cc: 3, lo: 3, mi: 4, pl: 5,
  vs: 6, vc: 7, hi: 8, ls: 9, ge: 10, lt: 11, gt: 12, le: 13, al: 14, nv: 15,
};

function stepSimdFp(st: Arm64SymState, ins: DecodedInsn, word: number): StepOutcome {
  const nextOff = ins.offset + 4;

  // IEEE-754 scalar & NEON vector FP lowering (`P4.3b`, conservative NaN payloads per ISA §4.3)
  if (
    ins.opClass === "neon_fp_arith" ||
    ins.opClass === "neon_cvt" ||
    ins.opClass === "neon_cmovcc" ||
    ins.opClass === "neon_cmp" ||
    (ins.opClass === "neon_mov" &&
      ins.opName === "fmov" &&
      (bits(word, 14, 10) === 16 || (bits(word, 12, 10) === 4 && bits(word, 9, 5) === 0)))
  ) {
    if (st.allowFp !== true) {
      if (ins.opClass === "neon_fp_arith" || ins.opClass === "neon_cvt" || ins.opClass === "neon_cmovcc") {
        return unmodeled(ins, "floating-point operations require --fp-model ieee or float spec");
      }
    } else {
      const fpRes = stepArm64FpInsn(ins, word, {
      rm: st.fpRoundingMode ?? "RNE",
      readVecIdx: (idx) => readVecIdx(st, idx),
      writeVecNarrowIdx: (idx, val, width) => writeVecNarrowIdx(st, idx, val, width),
      readGprIdx: (idx, is64) => readGprIdx(st, idx, is64, false),
      writeGprIdx: (idx, val, is64) => writeGprIdx(st, idx, val, is64, false),
      setNzcv: (n, z, c, v) => {
        st.nf = bindBool(st, n);
        st.zf = bindBool(st, z);
        st.cf = bindBool(st, c);
        st.vf = bindBool(st, v);
      },
      evalCond: (cond) => {
        const ci = ARM64_COND_NAME_TO_IDX[cond.toLowerCase()];
        return ci === undefined ? null : evalArm64CondIdx(st, ci);
      },
      freshBv: (w, constraint, exact) => {
        if (exact !== true) markArm64OverApproximated(st);
        const sym = "arm64_fpbv_" + String(st.nextSym.n);
        st.nextSym.n += 1;
        const decl = "(declare-const " + sym + " (_ BitVec " + String(w) + "))";
        const c = constraint(sym);
        chargeChars(st.termBudget, decl.length + c.length);
        if (st.termBudget.remaining < 0) return null;
        st.decls.push(decl);
        st.path.push(c);
        return sym;
      },
      bindBv: (w, expr) => bindBv(st, w, expr),
    });
      if (fpRes.handled) {
        if (!fpRes.ok) return unmodeled(ins, fpRes.message);
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }
      if (ins.opClass === "neon_fp_arith" || ins.opClass === "neon_cvt" || ins.opClass === "neon_cmovcc") {
        return unmodeled(ins, "floating-point instruction form is not modeled");
      }
    }
  }

  // Scalar FMOV GPR <-> FP/SIMD bitcast (exact bit transfer, no FP arithmetic)
  if (bits(word, 30, 24) === 0x1e && bit(word, 21) === 1 && bits(word, 15, 10) === 0) {
    const sf = bit(word, 31) === 1;
    const ftype = bits(word, 23, 22);
    const rmode = bits(word, 20, 19);
    const opcode = bits(word, 18, 16);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);

    // FMOV Xd, Vn.D[1] / FMOV Vd.D[1], Xn
    if (sf && ftype === 2 && rmode === 1 && (opcode === 6 || opcode === 7)) {
      if (opcode === 6) {
        const vn = readVecIdx(st, rn);
        if (vn === null) return unmodeled(ins);
        const hi64 = bindBv(st, 64, "((_ extract 127 64) " + vn + ")");
        if (!writeGprIdx(st, rd, hi64, true, false)) return unmodeled(ins, "forbidden register");
      } else {
        const vd = readVecIdx(st, rd);
        const xn = readGprIdx(st, rn, true, false);
        if (vd === null || xn === null) return unmodeled(ins, "forbidden register");
        const merged = "(concat " + xn + " ((_ extract 63 0) " + vd + "))";
        if (!writeVecIdx(st, rd, merged)) return unmodeled(ins);
      }
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // FMOV Wd/Sn, Sn/Wd, Xd/Dn, Dn/Xd
    if (rmode === 0 && (opcode === 6 || opcode === 7) && ((sf && ftype === 1) || (!sf && ftype === 0))) {
      const bitW = sf ? 64 : 32;
      if (opcode === 6) {
        const vn = readVecIdx(st, rn);
        if (vn === null) return unmodeled(ins);
        const val = bindBv(st, bitW, "((_ extract " + String(bitW - 1) + " 0) " + vn + ")");
        if (!writeGprIdx(st, rd, val, sf, false)) return unmodeled(ins, "forbidden register");
      } else {
        const gn = readGprIdx(st, rn, sf, false);
        if (gn === null) return unmodeled(ins, "forbidden register");
        if (!writeVecNarrowIdx(st, rd, gn, bitW)) return unmodeled(ins);
      }
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
    return unmodeled(ins);
  }

  // Scalar ADDP Dd, Vn.2D: 0101 1110 1111 0001 1011 10 Rn Rd
  if (((word & 0xfffffc00) >>> 0) === 0x5ef1b800) {
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const vn = readVecIdx(st, rn);
    if (vn === null) return unmodeled(ins);
    const lo = "((_ extract 63 0) " + vn + ")";
    const hi = "((_ extract 127 64) " + vn + ")";
    const sum = bindBv(st, 64, "(bvadd " + lo + " " + hi + ")");
    if (!writeVecNarrowIdx(st, rd, sum, 64)) return unmodeled(ins);
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  // Advanced SIMD vector encodings: bit 31 = 0, bits[28:24] = 01110
  if (bit(word, 31) === 0 && bits(word, 28, 24) === 0x0e) {
    const qBit = bit(word, 30);
    const uBit = bit(word, 29);
    const size = bits(word, 23, 22);
    const rm = bits(word, 20, 16);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const totalBits = qBit === 1 ? 128 : 64;

    // Three same: bit 21 = 1, bit 10 = 1
    if (bit(word, 21) === 1 && bit(word, 10) === 1) {
      const opcode = bits(word, 15, 11);
      const vn = readVecIdx(st, rn);
      const vm = readVecIdx(st, rm);
      if (vn === null || vm === null) return unmodeled(ins);

      // Bitwise ops (opcode === 3)
      if (opcode === 3) {
        const a = qBit === 1 ? vn : "((_ extract 63 0) " + vn + ")";
        const b = qBit === 1 ? vm : "((_ extract 63 0) " + vm + ")";
        let res: string;
        if (uBit === 0) {
          if (size === 0) res = "(bvand " + a + " " + b + ")";
          else if (size === 1) res = "(bvand " + a + " (bvnot " + b + "))";
          else if (size === 2) res = rn === rm ? a : "(bvor " + a + " " + b + ")";
          else res = "(bvor " + a + " (bvnot " + b + "))";
        } else {
          if (size === 0) {
            res = "(bvxor " + a + " " + b + ")";
          } else {
            const vd = readVecIdx(st, rd);
            if (vd === null) return unmodeled(ins);
            const d = qBit === 1 ? vd : "((_ extract 63 0) " + vd + ")";
            if (size === 1) res = "(bvor (bvand " + d + " " + a + ") (bvand (bvnot " + d + ") " + b + "))";
            else if (size === 2) res = "(bvor (bvand " + b + " " + a + ") (bvand (bvnot " + b + ") " + d + "))";
            else res = "(bvor (bvand (bvnot " + b + ") " + a + ") (bvand " + b + " " + d + "))";
          }
        }
        if (!writeVecNarrowIdx(st, rd, res, totalBits)) return unmodeled(ins);
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }

      // Integer lane operations
      const laneBits = 8 << size;
      const numLanes = totalBits / laneBits;
      const size3Ok = !(size === 3 && qBit === 0);
      const outLanes: string[] = [];

      if (opcode === 16 && size3Ok) {
        const op = uBit === 0 ? "bvadd" : "bvsub";
        for (let i = 0; i < numLanes; i++) {
          outLanes.push("(" + op + " " + extractLane(vn, i, laneBits) + " " + extractLane(vm, i, laneBits) + ")");
        }
      } else if (opcode === 23 && uBit === 0 && size3Ok) {
        // ADDP vector pairwise add
        const half = numLanes >>> 1;
        for (let i = 0; i < half; i++) {
          outLanes.push("(bvadd " + extractLane(vn, i * 2, laneBits) + " " + extractLane(vn, i * 2 + 1, laneBits) + ")");
        }
        for (let i = 0; i < half; i++) {
          outLanes.push("(bvadd " + extractLane(vm, i * 2, laneBits) + " " + extractLane(vm, i * 2 + 1, laneBits) + ")");
        }
      } else if ((opcode === 1 || opcode === 5) && size3Ok) {
        const isSub = opcode === 5;
        const unsigned = uBit === 1;
        for (let i = 0; i < numLanes; i++) {
          outLanes.push(buildSatAddSub(extractLane(vn, i, laneBits), extractLane(vm, i, laneBits), laneBits, isSub, unsigned));
        }
      } else if ((opcode === 6 || opcode === 7 || opcode === 17) && size3Ok) {
        for (let i = 0; i < numLanes; i++) {
          const la = extractLane(vn, i, laneBits);
          const lb = extractLane(vm, i, laneBits);
          let pred: string;
          if (opcode === 6) pred = (uBit === 0 ? "(bvsgt " : "(bvugt ") + la + " " + lb + ")";
          else if (opcode === 7) pred = (uBit === 0 ? "(bvsge " : "(bvuge ") + la + " " + lb + ")";
          else if (uBit === 0) pred = "(not (= (bvand " + la + " " + lb + ") " + bvZero(laneBits) + "))";
          else pred = "(= " + la + " " + lb + ")";
          outLanes.push("(ite " + pred + " " + bvAllOnes(laneBits) + " " + bvZero(laneBits) + ")");
        }
      } else if (size !== 3 && opcode === 19 && uBit === 0) {
        for (let i = 0; i < numLanes; i++) {
          outLanes.push("(bvmul " + extractLane(vn, i, laneBits) + " " + extractLane(vm, i, laneBits) + ")");
        }
      } else if (size !== 3 && opcode === 18) {
        const vd = readVecIdx(st, rd);
        if (vd === null) return unmodeled(ins);
        const op = uBit === 0 ? "bvadd" : "bvsub";
        for (let i = 0; i < numLanes; i++) {
          const ld = extractLane(vd, i, laneBits);
          const prod = "(bvmul " + extractLane(vn, i, laneBits) + " " + extractLane(vm, i, laneBits) + ")";
          outLanes.push("(" + op + " " + ld + " " + prod + ")");
        }
      } else if (size !== 3 && (opcode === 12 || opcode === 13 || opcode === 14)) {
        for (let i = 0; i < numLanes; i++) {
          const la = extractLane(vn, i, laneBits);
          const lb = extractLane(vm, i, laneBits);
          if (opcode === 12) {
            const cmp = uBit === 0 ? "bvsgt" : "bvugt";
            outLanes.push("(ite (" + cmp + " " + la + " " + lb + ") " + la + " " + lb + ")");
          } else if (opcode === 13) {
            const cmp = uBit === 0 ? "bvslt" : "bvult";
            outLanes.push("(ite (" + cmp + " " + la + " " + lb + ") " + la + " " + lb + ")");
          } else {
            const cmp = uBit === 0 ? "bvsge" : "bvuge";
            outLanes.push("(ite (" + cmp + " " + la + " " + lb + ") (bvsub " + la + " " + lb + ") (bvsub " + lb + " " + la + "))");
          }
        }
      } else {
        return unmodeled(ins);
      }

      if (!writeVecIdx(st, rd, concatLanes(outLanes, totalBits))) return unmodeled(ins);
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Three different: bit 21 = 1, bits[11:10] = 00
    if (bit(word, 21) === 1 && bits(word, 11, 10) === 0) {
      const opcode = bits(word, 15, 12);
      if ((opcode === 0 || opcode === 1) && size <= 2) {
        const vn = readVecIdx(st, rn);
        const vm = readVecIdx(st, rm);
        if (vn === null || vm === null) return unmodeled(ins);
        const srcBits = 8 << size;
        const dstBits = srcBits * 2;
        const nLanes = 64 / srcBits;
        const baseLane = qBit === 1 ? nLanes : 0;
        const extOp = uBit === 0 ? "sign_extend" : "zero_extend";
        const outLanes: string[] = [];
        for (let i = 0; i < nLanes; i++) {
          const la =
            opcode === 0
              ? "((_ " + extOp + " " + String(srcBits) + ") " + extractLane(vn, baseLane + i, srcBits) + ")"
              : extractLane(vn, i, dstBits);
          const lb = "((_ " + extOp + " " + String(srcBits) + ") " + extractLane(vm, baseLane + i, srcBits) + ")";
          outLanes.push(bindBv(st, dstBits, "(bvadd " + la + " " + lb + ")"));
        }
        if (!writeVecIdx(st, rd, concatLanes(outLanes, 128))) return unmodeled(ins);
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }
      if ((opcode === 8 || opcode === 10 || opcode === 12) && size <= 2) {
        const vn = readVecIdx(st, rn);
        const vm = readVecIdx(st, rm);
        const isAdd = opcode === 8;
        const isSub = opcode === 10;
        const vd = isAdd || isSub ? readVecIdx(st, rd) : null;
        if (vn === null || vm === null || ((isAdd || isSub) && vd === null)) return unmodeled(ins);
        const srcBits = 8 << size;
        const dstBits = srcBits * 2;
        const nLanes = 64 / srcBits;
        const baseLane = qBit === 1 ? nLanes : 0;
        const extOp = uBit === 0 ? "sign_extend" : "zero_extend";
        const outLanes: string[] = [];
        for (let i = 0; i < nLanes; i++) {
          const la = "((_ " + extOp + " " + String(srcBits) + ") " + extractLane(vn, baseLane + i, srcBits) + ")";
          const lb = "((_ " + extOp + " " + String(srcBits) + ") " + extractLane(vm, baseLane + i, srcBits) + ")";
          const prod = bindBv(st, dstBits, "(bvmul " + la + " " + lb + ")");
          if (isAdd || isSub) {
            const acc = extractLane(vd as string, i, dstBits);
            outLanes.push(bindBv(st, dstBits, (isAdd ? "(bvadd " : "(bvsub ") + acc + " " + prod + ")"));
          } else {
            outLanes.push(prod);
          }
        }
        if (!writeVecIdx(st, rd, concatLanes(outLanes, 128))) return unmodeled(ins);
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      }
      return unmodeled(ins);
    }

    // ARMv8.2-A DotProd vector (`sdot`/`udot`): bits[23:21] = 100 (size=2, bit21=0), bits[15:10] = 100101
    if (bits(word, 23, 21) === 4 && bits(word, 15, 10) === 0x25) {
      const vd = readVecIdx(st, rd);
      const vn = readVecIdx(st, rn);
      const vm = readVecIdx(st, rm);
      if (vd === null || vn === null || vm === null) return unmodeled(ins);
      const numLanes = qBit === 1 ? 4 : 2;
      const extOp = uBit === 0 ? "sign_extend" : "zero_extend";
      const outLanes: string[] = [];
      for (let i = 0; i < numLanes; i++) {
        let sum = extractLane(vd, i, 32);
        for (let k = 0; k < 4; k++) {
          const ba = "((_ " + extOp + " 24) " + extractLane(vn, i * 4 + k, 8) + ")";
          const bb = "((_ " + extOp + " 24) " + extractLane(vm, i * 4 + k, 8) + ")";
          sum = bindBv(st, 32, "(bvadd " + sum + " (bvmul " + ba + " " + bb + "))");
        }
        outLanes.push(sum);
      }
      if (!writeVecIdx(st, rd, concatLanes(outLanes, totalBits))) return unmodeled(ins);
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Copy: bits[23:21] = 000, bit 15 = 0, bit 10 = 1
    if (bits(word, 23, 21) === 0 && bit(word, 15) === 0 && bit(word, 10) === 1) {
      const imm5 = bits(word, 20, 16);
      const imm4 = bits(word, 14, 11);
      if (imm5 === 0) return unmodeled(ins);
      let lane = 0;
      while (((imm5 >>> lane) & 1) === 0 && lane < 5) lane += 1;
      if (lane > 3) return unmodeled(ins);
      const laneBits = 8 << lane;
      const dstIdx = imm5 >>> (lane + 1);

      if (uBit === 1) {
        // INS element
        if (qBit !== 1) return unmodeled(ins);
        const srcIdx = imm4 >>> lane;
        const vd = readVecIdx(st, rd);
        const vn = readVecIdx(st, rn);
        if (vd === null || vn === null) return unmodeled(ins);
        const elem = extractLane(vn, srcIdx, laneBits);
        if (!writeVecIdx(st, rd, replaceLane128(vd, dstIdx, laneBits, elem))) return unmodeled(ins);
      } else if (imm4 === 0) {
        // DUP element
        const vn = readVecIdx(st, rn);
        if (vn === null) return unmodeled(ins);
        const elem = bindBv(st, laneBits, extractLane(vn, dstIdx, laneBits));
        const numLanes = totalBits / laneBits;
        const outLanes: string[] = [];
        for (let i = 0; i < numLanes; i++) outLanes.push(elem);
        if (!writeVecIdx(st, rd, concatLanes(outLanes, totalBits))) return unmodeled(ins);
      } else if (imm4 === 1) {
        // DUP general
        const gn = readGprIdx(st, rn, lane === 3, false);
        if (gn === null) return unmodeled(ins, "forbidden register");
        const elem = bindBv(st, laneBits, laneBits === (lane === 3 ? 64 : 32) ? gn : "((_ extract " + String(laneBits - 1) + " 0) " + gn + ")");
        const numLanes = totalBits / laneBits;
        const outLanes: string[] = [];
        for (let i = 0; i < numLanes; i++) outLanes.push(elem);
        if (!writeVecIdx(st, rd, concatLanes(outLanes, totalBits))) return unmodeled(ins);
      } else if (imm4 === 3) {
        // INS general
        const vd = readVecIdx(st, rd);
        const gn = readGprIdx(st, rn, lane === 3, false);
        if (vd === null || gn === null) return unmodeled(ins, "forbidden register");
        const elem = laneBits === (lane === 3 ? 64 : 32) ? gn : "((_ extract " + String(laneBits - 1) + " 0) " + gn + ")";
        if (!writeVecIdx(st, rd, replaceLane128(vd, dstIdx, laneBits, elem))) return unmodeled(ins);
      } else if (imm4 === 5 || imm4 === 7) {
        // SMOV (5) / UMOV (7)
        const vn = readVecIdx(st, rn);
        if (vn === null) return unmodeled(ins);
        const is64 = qBit === 1;
        const dstW = is64 ? 64 : 32;
        const elem = extractLane(vn, dstIdx, laneBits);
        const extOp = imm4 === 5 ? "sign_extend" : "zero_extend";
        const res = laneBits === dstW ? elem : "((_ " + extOp + " " + String(dstW - laneBits) + ") " + elem + ")";
        if (!writeGprIdx(st, rd, bindBv(st, dstW, res), is64, false)) return unmodeled(ins, "forbidden register");
      } else {
        return unmodeled(ins);
      }
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Permute (UZP1/TRN1/ZIP1/UZP2/TRN2/ZIP2): bit 29=0, bit 21=0, bit 15=0, bits[11:10]=10
    if (uBit === 0 && bit(word, 21) === 0 && bit(word, 15) === 0 && bits(word, 11, 10) === 2) {
      const opcode = bits(word, 14, 12);
      const vn = readVecIdx(st, rn);
      const vm = readVecIdx(st, rm);
      if (vn === null || vm === null) return unmodeled(ins);
      const laneBits = 8 << size;
      const numLanes = totalBits / laneBits;
      const outLanes: string[] = [];
      if (opcode === 1 || opcode === 5) {
        // UZP1 (1) / UZP2 (5)
        const part = opcode === 5 ? 1 : 0;
        const half = numLanes / 2;
        for (let i = 0; i < half; i++) outLanes.push(extractLane(vn, i * 2 + part, laneBits));
        for (let i = 0; i < half; i++) outLanes.push(extractLane(vm, i * 2 + part, laneBits));
      } else if (opcode === 2 || opcode === 6) {
        // TRN1 (2) / TRN2 (6)
        const part = opcode === 6 ? 1 : 0;
        for (let i = 0; i < numLanes; i += 2) {
          outLanes.push(extractLane(vn, i + part, laneBits));
          outLanes.push(extractLane(vm, i + part, laneBits));
        }
      } else if (opcode === 3 || opcode === 7) {
        // ZIP1 (3) / ZIP2 (7)
        const base = opcode === 7 ? numLanes / 2 : 0;
        const half = numLanes / 2;
        for (let i = 0; i < half; i++) {
          outLanes.push(extractLane(vn, base + i, laneBits));
          outLanes.push(extractLane(vm, base + i, laneBits));
        }
      } else {
        return unmodeled(ins);
      }
      if (!writeVecIdx(st, rd, concatLanes(outLanes, totalBits))) return unmodeled(ins);
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // EXT: bit 29=1, bits[23:21]=000, bit 15=0, bit 10=0
    if (uBit === 1 && bits(word, 23, 21) === 0 && bit(word, 15) === 0 && bit(word, 10) === 0) {
      const imm4 = bits(word, 14, 11);
      const vn = readVecIdx(st, rn);
      const vm = readVecIdx(st, rm);
      if (vn === null || vm === null) return unmodeled(ins);
      const numBytes = qBit === 1 ? 16 : 8;
      const outBytes: string[] = [];
      for (let i = 0; i < numBytes; i++) {
        const pos = imm4 + i;
        if (pos < numBytes) outBytes.push(extractLane(vn, pos, 8));
        else outBytes.push(extractLane(vm, pos - numBytes, 8));
      }
      if (!writeVecIdx(st, rd, concatLanes(outBytes, totalBits))) return unmodeled(ins);
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // TBL / TBX: bit 29=0, bits[23:21]=000, bit 15=0, bits[11:10]=00
    if (uBit === 0 && bits(word, 23, 21) === 0 && bit(word, 15) === 0 && bits(word, 11, 10) === 0) {
      const len = bits(word, 14, 13);
      const isTbx = bit(word, 12) === 1;
      const vm = readVecIdx(st, rm);
      const vd = isTbx ? readVecIdx(st, rd) : null;
      if (vm === null || (isTbx && vd === null)) return unmodeled(ins);
      const tblBytes: string[] = [];
      for (let r = 0; r <= len; r++) {
        const vr = readVecIdx(st, (rn + r) & 31);
        if (vr === null) return unmodeled(ins);
        for (let b = 0; b < 16; b++) tblBytes.push(bindBv(st, 8, extractLane(vr, b, 8)));
      }
      const numBytes = qBit === 1 ? 16 : 8;
      const outBytes: string[] = [];
      for (let i = 0; i < numBytes; i++) {
        const idxByte = bindBv(st, 8, extractLane(vm, i, 8));
        let expr = isTbx ? extractLane(vd as string, i, 8) : bv8Hex(0);
        for (let t = tblBytes.length - 1; t >= 0; t--) {
          expr = "(ite (= " + idxByte + " " + bv8Hex(t) + ") " + (tblBytes[t] as string) + " " + expr + ")";
        }
        outBytes.push(bindBv(st, 8, expr));
      }
      if (!writeVecIdx(st, rd, concatLanes(outBytes, totalBits))) return unmodeled(ins);
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Two-register misc: bits[21:17] = 10000, bits[11:10] = 10
    if (bits(word, 21, 17) === 0x10 && bits(word, 11, 10) === 2) {
      const opcode = bits(word, 16, 12);
      const vn = readVecIdx(st, rn);
      if (vn === null) return unmodeled(ins);
      const laneBits = 8 << size;
      const numLanes = totalBits / laneBits;
      const outLanes: string[] = [];

      if ((uBit === 0 && opcode === 0 && size <= 2) || (uBit === 1 && opcode === 0 && size <= 1) || (uBit === 0 && opcode === 1 && size === 0)) {
        // REV64 / REV32 / REV16
        const containerBits = opcode === 1 ? 16 : uBit === 1 ? 32 : 64;
        const elemsPerGroup = containerBits / laneBits;
        for (let g = 0; g < numLanes; g += elemsPerGroup) {
          for (let e = elemsPerGroup - 1; e >= 0; e--) {
            outLanes.push(extractLane(vn, g + e, laneBits));
          }
        }
      } else if (opcode === 5 && size === 0) {
        if (uBit === 0) {
          // CNT
          for (let i = 0; i < numLanes; i++) outLanes.push(buildPopcnt8(extractLane(vn, i, 8)));
        } else {
          // MVN (NOT)
          const sub = qBit === 1 ? vn : "((_ extract 63 0) " + vn + ")";
          if (!writeVecNarrowIdx(st, rd, "(bvnot " + sub + ")", totalBits)) return unmodeled(ins);
          st.loc = { kind: "at", offset: nextOff };
          return { ok: true, next: [st] };
        }
      } else if ((opcode === 2 || opcode === 6) && size <= 2) {
        // SADDLP (uBit=0,op=2), UADDLP (uBit=1,op=2), SADALP (uBit=0,op=6), UADALP (uBit=1,op=6)
        const dstBits = laneBits * 2;
        const numDstLanes = totalBits / dstBits;
        const extOp = uBit === 0 ? "sign_extend" : "zero_extend";
        const vd = opcode === 6 ? readVecIdx(st, rd) : null;
        if (opcode === 6 && vd === null) return unmodeled(ins);
        for (let i = 0; i < numDstLanes; i++) {
          const e0 = "((_ " + extOp + " " + String(laneBits) + ") " + extractLane(vn, i * 2, laneBits) + ")";
          const e1 = "((_ " + extOp + " " + String(laneBits) + ") " + extractLane(vn, i * 2 + 1, laneBits) + ")";
          const pairSum = "(bvadd " + e0 + " " + e1 + ")";
          const laneExpr = vd !== null ? "(bvadd " + extractLane(vd, i, dstBits) + " " + pairSum + ")" : pairSum;
          outLanes.push(bindBv(st, dstBits, laneExpr));
        }
      } else if (uBit === 0 && opcode === 18 && size <= 2) {
        // XTN / XTN2
        const dstBits = 8 << size;
        const srcBits = dstBits * 2;
        const nLanes = 64 / dstBits;
        const narrowLanes: string[] = [];
        for (let i = 0; i < nLanes; i++) {
          const sl = extractLane(vn, i, srcBits);
          narrowLanes.push("((_ extract " + String(dstBits - 1) + " 0) " + sl + ")");
        }
        const half64 = concatLanesRaw(narrowLanes);
        if (qBit === 0) {
          if (!writeVecNarrowIdx(st, rd, half64, 64)) return unmodeled(ins);
        } else {
          const vd = readVecIdx(st, rd);
          if (vd === null) return unmodeled(ins);
          const merged = "(concat " + half64 + " ((_ extract 63 0) " + vd + "))";
          if (!writeVecIdx(st, rd, merged)) return unmodeled(ins);
        }
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      } else if (uBit === 1 && opcode === 19 && size <= 2) {
        // SHLL / SHLL2: shift left long by element size
        const srcBits = 8 << size;
        const dstBits = srcBits * 2;
        const nLanes = 64 / srcBits;
        const baseLane = qBit === 1 ? nLanes : 0;
        const wideLanes: string[] = [];
        for (let i = 0; i < nLanes; i++) {
          wideLanes.push(bindBv(st, dstBits, "(concat " + extractLane(vn, baseLane + i, srcBits) + " " + bvZero(srcBits) + ")"));
        }
        if (!writeVecIdx(st, rd, concatLanes(wideLanes, 128))) return unmodeled(ins);
        st.loc = { kind: "at", offset: nextOff };
        return { ok: true, next: [st] };
      } else if (opcode === 11 && !(size === 3 && qBit === 0)) {
        // ABS (uBit=0) / NEG (uBit=1)
        for (let i = 0; i < numLanes; i++) {
          const la = extractLane(vn, i, laneBits);
          if (uBit === 0) outLanes.push("(ite (bvslt " + la + " " + bvZero(laneBits) + ") (bvneg " + la + ") " + la + ")");
          else outLanes.push("(bvneg " + la + ")");
        }
      } else if ((opcode === 8 || opcode === 9 || opcode === 10) && !(size === 3 && qBit === 0)) {
        // Compare with zero
        for (let i = 0; i < numLanes; i++) {
          const la = extractLane(vn, i, laneBits);
          const z = bvZero(laneBits);
          let pred: string;
          if (opcode === 8) pred = (uBit === 0 ? "(bvsgt " : "(bvsge ") + la + " " + z + ")";
          else if (opcode === 9) pred = (uBit === 0 ? "(= " : "(bvsle ") + la + " " + z + ")";
          else if (uBit === 0) pred = "(bvslt " + la + " " + z + ")";
          else return unmodeled(ins);
          outLanes.push("(ite " + pred + " " + bvAllOnes(laneBits) + " " + z + ")");
        }
      } else {
        return unmodeled(ins);
      }

      if (!writeVecIdx(st, rd, concatLanes(outLanes, totalBits))) return unmodeled(ins);
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Across lanes: bits[21:17] = 11000, bits[11:10] = 10
    if (bits(word, 21, 17) === 0x18 && bits(word, 11, 10) === 2) {
      const opcode = bits(word, 16, 12);
      const vn = readVecIdx(st, rn);
      if (vn === null) return unmodeled(ins);
      const intValid = size === 0 || size === 1 || (size === 2 && qBit === 1);
      if (!intValid) return unmodeled(ins);
      const laneBits = 8 << size;
      const numLanes = totalBits / laneBits;
      if (opcode === 3) {
        // SADDLV (uBit=0) / UADDLV (uBit=1): sum widened to 2*laneBits
        const dstBits = laneBits * 2;
        const extOp = uBit === 0 ? "sign_extend" : "zero_extend";
        let acc = "((_ " + extOp + " " + String(laneBits) + ") " + extractLane(vn, 0, laneBits) + ")";
        for (let i = 1; i < numLanes; i++) {
          acc = "(bvadd " + acc + " ((_ " + extOp + " " + String(laneBits) + ") " + extractLane(vn, i, laneBits) + "))";
        }
        if (!writeVecNarrowIdx(st, rd, acc, dstBits)) return unmodeled(ins);
      } else if (opcode === 10 || opcode === 26 || (opcode === 27 && uBit === 0)) {
        let acc = bindBv(st, laneBits, extractLane(vn, 0, laneBits));
        for (let i = 1; i < numLanes; i++) {
          const cur = bindBv(st, laneBits, extractLane(vn, i, laneBits));
          if (opcode === 27) {
            acc = bindBv(st, laneBits, "(bvadd " + acc + " " + cur + ")");
          } else if (opcode === 10) {
            const cmp = uBit === 0 ? "bvsgt" : "bvugt";
            acc = bindBv(st, laneBits, "(ite (" + cmp + " " + cur + " " + acc + ") " + cur + " " + acc + ")");
          } else {
            const cmp = uBit === 0 ? "bvslt" : "bvult";
            acc = bindBv(st, laneBits, "(ite (" + cmp + " " + cur + " " + acc + ") " + cur + " " + acc + ")");
          }
        }
        if (!writeVecNarrowIdx(st, rd, acc, laneBits)) return unmodeled(ins);
      } else {
        return unmodeled(ins);
      }
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
  }

  // Advanced SIMD modified immediate & shift by immediate: bit 31=0, bits[28:23]=011110, bit 10=1
  if (bit(word, 31) === 0 && bits(word, 28, 23) === 0x1e && bit(word, 10) === 1) {
    const immh = bits(word, 22, 19);
    const qBit = bit(word, 30);
    const uBit = bit(word, 29);
    const rd = bits(word, 4, 0);
    const totalBits = qBit === 1 ? 128 : 64;

    if (immh === 0) {
      if (bit(word, 11) !== 0) return unmodeled(ins);
      const abc = bits(word, 18, 16);
      const cmode = bits(word, 15, 12);
      const defgh = bits(word, 9, 5);
      const imm8 = ((abc << 5) | defgh) & 0xff;
      const expanded = expandNeonModImm(uBit, cmode, imm8, qBit);
      if (expanded === null) return unmodeled(ins, "floating-point vector immediate is not modeled");
      if (expanded.kind === "mov") {
        if (!writeVecIdx(st, rd, expanded.val128)) return unmodeled(ins);
      } else {
        const vd = readVecIdx(st, rd);
        if (vd === null) return unmodeled(ins);
        const cur = qBit === 1 ? vd : "((_ extract 63 0) " + vd + ")";
        const mask = qBit === 1 ? expanded.val128 : "((_ extract 63 0) " + expanded.val128 + ")";
        const res = expanded.kind === "orr" ? "(bvor " + cur + " " + mask + ")" : "(bvand " + cur + " (bvnot " + mask + "))";
        if (!writeVecNarrowIdx(st, rd, res, totalBits)) return unmodeled(ins);
      }
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    // Shift by immediate: SHRN / SHRN2 / SHL / SLI / SRI / SSRA / USRA / SSHR / USHR
    const immb = bits(word, 18, 16);
    const opcode = bits(word, 15, 11);
    const rn = bits(word, 9, 5);
    const vn = readVecIdx(st, rn);
    if (vn === null) return unmodeled(ins);
    const immhb = (immh << 3) | immb;

    if (opcode === 16 && uBit === 0 && (immh & 8) === 0) {
      // SHRN / SHRN2
      const dstBits = (immh & 4) !== 0 ? 32 : (immh & 2) !== 0 ? 16 : 8;
      const srcBits = dstBits * 2;
      const sh = srcBits - immhb;
      const nLanes = 64 / dstBits;
      const narrowLanes: string[] = [];
      for (let i = 0; i < nLanes; i++) {
        const sl = extractLane(vn, i, srcBits);
        narrowLanes.push("((_ extract " + String(sh + dstBits - 1) + " " + String(sh) + ") " + sl + ")");
      }
      const half64 = concatLanesRaw(narrowLanes);
      if (qBit === 0) {
        if (!writeVecNarrowIdx(st, rd, half64, 64)) return unmodeled(ins);
      } else {
        const vd = readVecIdx(st, rd);
        if (vd === null) return unmodeled(ins);
        const merged = "(concat " + half64 + " ((_ extract 63 0) " + vd + "))";
        if (!writeVecIdx(st, rd, merged)) return unmodeled(ins);
      }
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }
    if (opcode === 20 && (immh & 8) === 0) {
      // SSHLL / SSHLL2 / SXTL / SXTL2 (uBit=0) and USHLL / USHLL2 / UXTL / UXTL2 (uBit=1)
      const srcBits = (immh & 4) !== 0 ? 32 : (immh & 2) !== 0 ? 16 : 8;
      const dstBits = srcBits * 2;
      const sh = immhb - srcBits;
      const nLanes = 64 / srcBits;
      const baseLane = qBit === 1 ? nLanes : 0;
      const extOp = uBit === 0 ? "sign_extend" : "zero_extend";
      const wideLanes: string[] = [];
      for (let i = 0; i < nLanes; i++) {
        const ext = "((_ " + extOp + " " + String(srcBits) + ") " + extractLane(vn, baseLane + i, srcBits) + ")";
        const laneExpr = sh === 0 ? ext : "(bvshl " + ext + " " + bvLit(sh, dstBits) + ")";
        wideLanes.push(bindBv(st, dstBits, laneExpr));
      }
      if (!writeVecIdx(st, rd, concatLanes(wideLanes, 128))) return unmodeled(ins);
      st.loc = { kind: "at", offset: nextOff };
      return { ok: true, next: [st] };
    }

    if ((immh & 8) !== 0 && qBit === 0) return unmodeled(ins);
    let laneBits = 8;
    if ((immh & 8) !== 0) laneBits = 64;
    else if ((immh & 4) !== 0) laneBits = 32;
    else if ((immh & 2) !== 0) laneBits = 16;
    const numLanes = totalBits / laneBits;
    const outLanes: string[] = [];

    if (opcode === 10 && uBit === 0) {
      const sh = immhb - laneBits;
      for (let i = 0; i < numLanes; i++) {
        const la = extractLane(vn, i, laneBits);
        outLanes.push(sh === 0 ? la : "(bvshl " + la + " " + bvLit(sh, laneBits) + ")");
      }
    } else if (opcode === 10 && uBit === 1) {
      // SLI: shift left and insert
      const vd = readVecIdx(st, rd);
      if (vd === null) return unmodeled(ins);
      const sh = immhb - laneBits;
      for (let i = 0; i < numLanes; i++) {
        const la = extractLane(vn, i, laneBits);
        const ld = extractLane(vd, i, laneBits);
        if (sh === 0) outLanes.push(la);
        else outLanes.push("(concat ((_ extract " + String(laneBits - 1 - sh) + " 0) " + la + ") ((_ extract " + String(sh - 1) + " 0) " + ld + "))");
      }
    } else if (opcode === 8 && uBit === 1) {
      // SRI: shift right and insert
      const vd = readVecIdx(st, rd);
      if (vd === null) return unmodeled(ins);
      const sh = 2 * laneBits - immhb;
      for (let i = 0; i < numLanes; i++) {
        const la = extractLane(vn, i, laneBits);
        const ld = extractLane(vd, i, laneBits);
        if (sh >= laneBits) outLanes.push(ld);
        else outLanes.push("(concat ((_ extract " + String(laneBits - 1) + " " + String(laneBits - sh) + ") " + ld + ") ((_ extract " + String(laneBits - 1) + " " + String(sh) + ") " + la + "))");
      }
    } else if (opcode === 2) {
      // SSRA (uBit=0) / USRA (uBit=1)
      const vd = readVecIdx(st, rd);
      if (vd === null) return unmodeled(ins);
      const sh = 2 * laneBits - immhb;
      const op = uBit === 0 ? "bvashr" : "bvlshr";
      for (let i = 0; i < numLanes; i++) {
        const la = extractLane(vn, i, laneBits);
        const ld = extractLane(vd, i, laneBits);
        let shifted: string;
        if (sh >= laneBits) {
          shifted = uBit === 0 ? "(bvashr " + la + " " + bvLit(laneBits - 1, laneBits) + ")" : bvZero(laneBits);
        } else {
          shifted = "(" + op + " " + la + " " + bvLit(sh, laneBits) + ")";
        }
        outLanes.push("(bvadd " + ld + " " + shifted + ")");
      }
    } else if (opcode === 0) {
      const sh = 2 * laneBits - immhb;
      const op = uBit === 0 ? "bvashr" : "bvlshr";
      for (let i = 0; i < numLanes; i++) {
        const la = extractLane(vn, i, laneBits);
        if (sh >= laneBits) {
          outLanes.push(uBit === 0 ? "(bvashr " + la + " " + bvLit(laneBits - 1, laneBits) + ")" : bvZero(laneBits));
        } else {
          outLanes.push("(" + op + " " + la + " " + bvLit(sh, laneBits) + ")");
        }
      }
    } else {
      return unmodeled(ins);
    }

    if (!writeVecIdx(st, rd, concatLanes(outLanes, totalBits))) return unmodeled(ins);
    st.loc = { kind: "at", offset: nextOff };
    return { ok: true, next: [st] };
  }

  return unmodeled(ins);
}

function stepArm64Insn(
  st: Arm64SymState,
  ins: DecodedInsn,
  word: number,
  codeBytes: readonly number[],
  calleeCtx: Arm64CalleeExecCtx | null = null,
  jtCtx: Arm64SmtJumpTableCtx | null = null,
): StepOutcome {
  // Fail-closed guard on forbidden platform register x18
  for (let i = 0; i < ins.readsRegs.length; i++) {
    if (ins.readsRegs[i] === "x18") return unmodeled(ins, "forbidden platform register x18");
  }
  for (let i = 0; i < ins.writesRegs.length; i++) {
    if (ins.writesRegs[i] === "x18") return unmodeled(ins, "forbidden platform register x18");
  }

  const op0 = bits(word, 28, 25);
  if ((op0 & 0xe) === 0x8) return stepDataProcImm(st, ins, word, jtCtx);
  if ((op0 & 0xe) === 0xa) return stepBranchSystem(st, ins, word, calleeCtx, jtCtx);
  if ((op0 & 0x5) === 0x4) return stepLoadStore(st, ins, word, codeBytes);
  if ((op0 & 0x7) === 0x5) return stepDataProcReg(st, ins, word);
  if ((op0 & 0x7) === 0x7) return stepSimdFp(st, ins, word);
  return unmodeled(ins);
}

type Arm64ParamBinding = {
  reg: string;
  minusReg: string | null;
};

type Arm64RetBinding = {
  loc: string;
  minusParam: string | null;
};

type LowerCtx = {
  spec: RoutineSpec;
  entryState: Arm64SymState;
  curState: Arm64SymState;
  paramBindings: Map<string, Arm64ParamBinding>;
  retBindings: Map<string, Arm64RetBinding>;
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
  callerStackWindow?: ProveCallerStackWindow | null;
  exactMemUnchanged?: boolean;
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
    case "ite": return exprSort(expr.thenExpr, ctx);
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

type LoweredExpr = {
  term: string;
  safe: string;
};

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

function u64Lit(v: number): SpecExpr {
  return { op: "lit", sort: "u64", raw: String(v), value: { lo: v, hi: 0, bit64: 0 }, boolValue: false };
}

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

function unrollForallGoals(expr: SpecExpr, stride: number): SpecExpr {
  switch (expr.op) {
    case "quant": {
      const strideLit = u64Lit(stride);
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
          parts.push({ op: "and", args: [inRange, substVar(expr.body, expr.varName, at)] });
        }
        return { op: "or", args: parts };
      }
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

function linearAddress(ptrName: string, off: SpecExpr): SpecExpr | null {
  if (off.op !== "bin" || off.binOp !== "sub") return null;
  const rhs = off.b;
  if (rhs.op !== "param" || rhs.name !== ptrName) return null;
  if (countPtrOccurrences(off.a, ptrName) !== 0) return null;
  return off.a;
}

function readStackBytesArm64(mem: string, spBase: string, disp: number, width: 1 | 4 | 8): string {
  if (width === 1) {
    const addr = disp === 0 ? spBase : "(bvadd " + spBase + " " + bv64Int(disp) + ")";
    return "(select " + mem + " " + addr + ")";
  }
  const bytesN: string[] = [];
  for (let b = width - 1; b >= 0; b--) {
    const off = disp + b;
    const addr = off === 0 ? spBase : "(bvadd " + spBase + " " + bv64Int(off) + ")";
    bytesN.push("(select " + mem + " " + addr + ")");
  }
  return "(concat " + bytesN.join(" ") + ")";
}

function readParamTerm(st: Arm64SymState, spec: RoutineSpec, paramBindings: Map<string, Arm64ParamBinding>, name: string): string | null {
  const p = findParam(spec, name);
  const binding = paramBindings.get(name);
  if (p === null || binding === undefined) return null;
  const extLoc = parseExtendedParamLoc(binding.reg);
  if (isStackParamLoc(extLoc)) {
    const sw = extendedStackLocWidth(extLoc) as 1 | 4 | 8;
    const spBase = st.regs.get("sp") as string;
    return readStackBytesArm64(st.mem, spBase, extLoc.disp, sw);
  }
  const sort: SpecSort = p.kind === "int" || p.kind === "float" ? p.sort : "u64";
  const regTerm = readRegForSort(st, binding.reg, sort);
  if (regTerm === null) return null;
  if (binding.minusReg !== null) {
    const minusTerm = readRegForSort(st, binding.minusReg, "u64");
    if (minusTerm === null) return null;
    return "(bvsub " + regTerm + " " + minusTerm + ")";
  }
  return regTerm;
}

function readParamAsU64(st: Arm64SymState, spec: RoutineSpec, paramBindings: Map<string, Arm64ParamBinding>, name: string): string | null {
  const p = findParam(spec, name);
  const t = readParamTerm(st, spec, paramBindings, name);
  if (p === null || t === null) return null;
  if (p.kind === "ptr" || p.sort === "u64") return t;
  const w = sortWidth(p.sort);
  return "((_ zero_extend " + String(64 - w) + ") " + t + ")";
}

function lowerSpanExprU64(
  span: SpecSpanExpr,
  entryState: Arm64SymState,
  spec: RoutineSpec,
  paramBindings: Map<string, Arm64ParamBinding>,
  termBudget: { remaining: number },
): { term: string; noOverflow: string[] } | null {
  if (span.op === "const") {
    if (!Number.isSafeInteger(span.value) || span.value < 0) return null;
    const t = bv64Int(span.value);
    if (!chargeChars(termBudget, t.length)) return null;
    return { term: t, noOverflow: [] };
  }
  if (span.op === "param") {
    const t = readParamAsU64(entryState, spec, paramBindings, span.name);
    if (t === null || !chargeChars(termBudget, t.length)) return null;
    return { term: t, noOverflow: [] };
  }
  const a = lowerSpanExprU64(span.a, entryState, spec, paramBindings, termBudget);
  const b = lowerSpanExprU64(span.b, entryState, spec, paramBindings, termBudget);
  if (a === null || b === null) return null;
  const noOverflow = [...a.noOverflow, ...b.noOverflow];
  let term: string;
  if (span.op === "add") {
    term = "(bvadd " + a.term + " " + b.term + ")";
    noOverflow.push("(bvuge " + term + " " + a.term + ")");
  } else if (span.op === "sub") {
    term = "(bvsub " + a.term + " " + b.term + ")";
    noOverflow.push("(bvuge " + a.term + " " + b.term + ")");
  } else {
    term = "(bvmul " + a.term + " " + b.term + ")";
    noOverflow.push("(= ((_ extract 127 64) (bvmul ((_ zero_extend 64) " + a.term + ") ((_ zero_extend 64) " + b.term + "))) #x0000000000000000)");
  }
  if (!chargeChars(termBudget, term.length)) return null;
  return { term, noOverflow };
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
    case "entry_reg": {
      const t = readRegForSort(ctx.entryState, expr.name, expr.sort);
      return t === null ? null : { term: t, safe: "true" };
    }
    case "param": {
      const t = readParamTerm(ctx.entryState, ctx.spec, ctx.paramBindings, expr.name);
      return t === null ? null : { term: t, safe: "true" };
    }
    case "result": {
      const r = findResult(ctx.spec, expr.name);
      if (r === null) return null;
      const re = ctx.retExprs.get(expr.name);
      if (re !== undefined) {
        return lowerExprChecked(re, { ...ctx, vars: new Map<string, string>() });
      }
      const binding = ctx.retBindings.get(expr.name);
      if (binding === undefined) return null;
      if (r.sort === "bool") {
        const ft = readFlagByName(ctx.curState, binding.loc);
        return ft === null ? null : { term: ft, safe: "true" };
      }
      const retExt = parseExtendedParamLoc(binding.loc);
      if (isStackParamLoc(retExt)) {
        const sw = extendedStackLocWidth(retExt) as 1 | 4 | 8;
        const entrySp = ctx.entryState.regs.get("sp") as string;
        return { term: readStackBytesArm64(ctx.curState.mem, entrySp, retExt.disp, sw), safe: "true" };
      }
      const t = readRegForSort(ctx.curState, binding.loc, r.sort);
      if (t === null) return null;
      if (binding.minusParam !== null) {
        const pTerm = readParamAsU64(ctx.entryState, ctx.spec, ctx.paramBindings, binding.minusParam);
        if (pTerm === null) return null;
        return { term: "(bvsub " + t + " " + pTerm + ")", safe: "true" };
      }
      return { term: t, safe: "true" };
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
        const w = sortWidth(exprSort(expr.a, ctx));
        const maskedB = "(bvand " + b.term + " " + bvLit(w - 1, w) + ")";
        return {
          term: "(" + (opMap[expr.binOp] as string) + " " + a.term + " " + maskedB + ")",
          safe: andSafe([a.safe, b.safe]),
        };
      }
      if (expr.binOp === "udiv" || expr.binOp === "urem") {
        const w = sortWidth(exprSort(expr.b, ctx));
        const nonzero = "(not (= " + b.term + " " + bvLit(0, w) + "))";
        return {
          term: "(" + (opMap[expr.binOp] as string) + " " + a.term + " " + b.term + ")",
          safe: andSafe([a.safe, b.safe, nonzero]),
        };
      }
      if (expr.binOp === "sdiv" || expr.binOp === "srem") {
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
      const base = readParamTerm(ctx.entryState, ctx.spec, ctx.paramBindings, expr.ptr);
      if (base === null) return null;
      const mem = expr.mem === "pre" ? ctx.entryState.mem : ctx.curState.mem;
      const folded = linearAddress(expr.ptr, expr.off);
      if (folded !== null) {
        const addr = lowerExprChecked(folded, ctx);
        if (addr === null) return null;
        return { term: loadMem(mem, addr.term, expr.width), safe: addr.safe };
      }
      const off = lowerExprChecked(expr.off, ctx);
      if (off === null) return null;
      return { term: loadMem(mem, "(bvadd " + base + " " + off.term + ")", expr.width), safe: off.safe };
    }
    case "quant": {
      const lo = lowerExprChecked(expr.lo, ctx);
      const hi = lowerExprChecked(expr.hi, ctx);
      if (lo === null || hi === null) return null;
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
      const sp0 = ctx.entryState.regs.get("sp") as string;
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const outsideParts: string[] = [];
      if (privBytes > 0) {
        const lo = "(bvsub " + sp0 + " " + bv64Int(privBytes) + ")";
        outsideParts.push("(or (bvult " + fa + " " + lo + ") (bvuge " + fa + " " + sp0 + "))");
      }
      if (hasWritableCaller && cw !== null) {
        const cLo = cw.forbiddenPrefixBytes === 0 ? sp0 : "(bvadd " + sp0 + " " + bv64Int(cw.forbiddenPrefixBytes) + ")";
        const cHi = "(bvadd " + sp0 + " " + bv64Int(cw.forbiddenPrefixBytes + cw.windowBytes) + ")";
        outsideParts.push("(or (bvult " + fa + " " + cLo + ") (bvuge " + fa + " " + cHi + "))");
      }
      const guard = outsideParts.length === 1 ? (outsideParts[0] as string) : "(and " + outsideParts.join(" ") + ")";
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> " + guard + " (= (select " + ctx.curState.mem + " " + fa + ") (select " + ctx.entryState.mem + " " + fa + "))))",
        safe: "true",
      };
    }
    case "frame_outside": {
      const base = readParamTerm(ctx.entryState, ctx.spec, ctx.paramBindings, expr.ptr);
      const off = lowerExprChecked(expr.off, ctx);
      const len = lowerExprChecked(expr.len, ctx);
      if (base === null || off === null || len === null) return null;
      const wLo = "(bvadd " + base + " " + off.term + ")";
      const wHi = "(bvadd " + wLo + " " + len.term + ")";
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const outBuf = "(or (bvult " + fa + " " + wLo + ") (bvuge " + fa + " " + wHi + "))";
      const privBytes = ctx.spec.stackBytes + ctx.spec.redZoneBytes;
      let guard = outBuf;
      if (privBytes > 0) {
        const sp0 = ctx.entryState.regs.get("sp") as string;
        const pLo = "(bvsub " + sp0 + " " + bv64Int(privBytes) + ")";
        guard = "(and " + outBuf + " (or (bvult " + fa + " " + pLo + ") (bvuge " + fa + " " + sp0 + ")))";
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
        const base = readParamTerm(ctx.entryState, ctx.spec, ctx.paramBindings, reg.ptr);
        const off = lowerExprChecked(reg.off, ctx);
        const len = lowerExprChecked(reg.len, ctx);
        if (base === null || off === null || len === null) return null;
        const wLo = "(bvadd " + base + " " + off.term + ")";
        const wHi = "(bvadd " + wLo + " " + len.term + ")";
        outsideParts.push("(or (bvult " + fa + " " + wLo + ") (bvuge " + fa + " " + wHi + "))");
        if (off.safe !== "true") safeParts.push(off.safe);
        if (len.safe !== "true") safeParts.push(len.safe);
      }
      const privBytes = ctx.spec.stackBytes + ctx.spec.redZoneBytes;
      if (privBytes > 0) {
        const sp0 = ctx.entryState.regs.get("sp") as string;
        const pLo = "(bvsub " + sp0 + " " + bv64Int(privBytes) + ")";
        outsideParts.push("(or (bvult " + fa + " " + pLo + ") (bvuge " + fa + " " + sp0 + "))");
      }
      const guard = outsideParts.length === 1 ? (outsideParts[0] as string) : "(and " + outsideParts.join(" ") + ")";
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> " + guard + " (= (select " + ctx.curState.mem + " " + fa + ") (select " + ctx.entryState.mem + " " + fa + "))))",
        safe: andSafe(safeParts),
      };
    }
    case "reg": {
      if (!validateArm64LocForSort(expr.name, expr.sort, false).ok) return null;
      const t = readRegForSort(ctx.curState, expr.name, expr.sort);
      return t === null ? null : { term: t, safe: "true" };
    }
    case "vec_broadcast_eq": {
      const vecIdx = parseArm64VecIdx(expr.reg);
      if (vecIdx === null) return null;
      const vecTerm = readVecIdx(ctx.curState, vecIdx);
      if (vecTerm === null) return null;
      const val = lowerExprChecked(expr.value, ctx);
      if (val === null) return null;
      const valSort = exprSort(expr.value, ctx);
      const byteTerm = valSort === "u8" ? val.term : "((_ extract 7 0) " + val.term + ")";
      const parts: string[] = [];
      for (let i = 0; i < 16; i++) parts.push(byteTerm);
      return { term: "(= " + vecTerm + " " + concatLanes(parts, 128) + ")", safe: val.safe };
    }
    case "vec_eq": {
      if (!isHex32(expr.hex)) return null;
      const vecIdx = parseArm64VecIdx(expr.reg);
      if (vecIdx === null) return null;
      const vecTerm = readVecIdx(ctx.curState, vecIdx);
      if (vecTerm === null) return null;
      return { term: "(= " + vecTerm + " #x" + expr.hex.toLowerCase() + ")", safe: "true" };
    }
    case "vec_lane": {
      const vecIdx = parseArm64VecIdx(expr.reg);
      if (vecIdx === null) return null;
      const maxLanes = 128 / expr.laneBits;
      if (!Number.isInteger(expr.index) || expr.index < 0 || expr.index >= maxLanes) return null;
      const vecTerm = readVecIdx(ctx.curState, vecIdx);
      if (vecTerm === null) return null;
      const raw = extractLane(vecTerm, expr.index, expr.laneBits);
      if (expr.laneBits === 16) return { term: "((_ zero_extend 16) " + raw + ")", safe: "true" };
      return { term: raw, safe: "true" };
    }
    case "vec_lane_sum": {
      const vecIdx = parseArm64VecIdx(expr.reg);
      if (vecIdx === null) return null;
      const vecTerm = readVecIdx(ctx.curState, vecIdx);
      if (vecTerm === null) return null;
      const nLanes = 128 / expr.laneBits;
      let sum = bv64Int(0);
      for (let i = 0; i < nLanes; i++) {
        const lane = extractLane(vecTerm, i, expr.laneBits);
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
          const sym = "arm64_spec_fpbv_" + String(ctx.curState.nextSym.n);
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
    case "flag": {
      const ft = readFlagByName(ctx.curState, expr.name);
      return ft === null ? null : { term: ft, safe: "true" };
    }
  }
}

function buildBindings(
  spec: RoutineSpec,
  hints: ProofHints | null,
):
  | {
      ok: true;
      paramBindings: Map<string, Arm64ParamBinding>;
      retBindings: Map<string, Arm64RetBinding>;
      retExprs: Map<string, SpecExpr>;
    }
  | { ok: false; code: string; message: string } {
  const hintParamMap = new Map<string, Arm64ParamBinding>();
  const hintRetMap = new Map<string, Arm64RetBinding>();
  const retExprs = new Map<string, SpecExpr>();
  if (hints !== null) {
    if (hints.target !== "linux-aarch64") {
      return { ok: false, code: "hints-unsupported-target", message: `AArch64 prover requires hints.target 'linux-aarch64', got '${hints.target}'` };
    }
    for (let i = 0; i < hints.regBindings.length; i++) {
      const b = hints.regBindings[i] as (typeof hints.regBindings)[number];
      hintParamMap.set(b.param, { reg: b.reg, minusReg: b.minusReg ?? null });
    }
    for (let i = 0; i < hints.retBindings.length; i++) {
      const b = hints.retBindings[i] as (typeof hints.retBindings)[number];
      hintRetMap.set(b.result, { loc: b.loc, minusParam: b.minusParam ?? null });
    }
    if (hints.retExprs !== undefined && hints.retExprs.length > 0) {
      if (spec.contractId !== null) {
        return { ok: false, code: "prove-contract-reg-conflict", message: "ret_exprs is forbidden on contract-backed routines" };
      }
      for (let i = 0; i < hints.retExprs.length; i++) {
        const re = hints.retExprs[i] as (typeof hints.retExprs)[number];
        const obsRes = validateRetExprObservation(re.expr);
        if (!obsRes.ok) {
          return { ok: false, code: obsRes.code, message: `ret_exprs['${re.result}']: ${obsRes.message}` };
        }
        retExprs.set(re.result, re.expr);
      }
    }
  }

  const paramBindings = new Map<string, Arm64ParamBinding>();
  const usedParamBases = new Map<string, string>();
  const usedParamStackSpans: { lo: number; hi: number; name: string }[] = [];
  const deltaEdges = new Map<string, string>();
  let nextFloatParamIdx = 0;
  let nextGprParamIdx = 0;
  // Arm AAPCS64 §6.8.2: arguments exceeding 8 GPRs (`x0..x7`) or 8 FP/SIMD regs (`v0..v7`)
  // are passed in declaration order on the stack in 8-byte slots starting at `NSAA = [sp + 0]`.
  let nextStackDisp = 0;
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind === "float") {
      const hintBinding = hintParamMap.get(p.name);
      const prefix = p.sort === "vec4f" || p.sort === "vec2d" || p.sort === "v128" ? "v" : p.sort === "f32" ? "s" : "d";
      let chosenReg: string;
      if (p.abiReg !== undefined) {
        if (hintBinding !== undefined && isStackParamLoc(parseExtendedParamLoc(hintBinding.reg))) {
          return {
            ok: false,
            code: "prove-contract-reg-conflict",
            message: `hint location '${hintBinding.reg}' conflicts with contract register '${p.abiReg}' for param '${p.name}'`,
          };
        }
        chosenReg = p.abiReg;
      } else if (hintBinding !== undefined) {
        chosenReg = hintBinding.reg;
      } else if (nextFloatParamIdx < 8) {
        chosenReg = prefix + String(nextFloatParamIdx);
        nextFloatParamIdx += 1;
      } else if (p.sort === "f32" || p.sort === "f64") {
        if (nextStackDisp > 4096) {
          return { ok: false, code: "prove-abi-overflow", message: `float param '${p.name}' exceeds 4096-byte AAPCS64 stack argument ceiling` };
        }
        chosenReg = (p.sort === "f32" ? "stack_f32:+" : "stack_f64:+") + String(nextStackDisp);
        nextStackDisp += 8;
      } else {
        return { ok: false, code: "prove-abi-overflow", message: `float param '${p.name}' exceeds 8 AAPCS64 FP argument registers (v0..v7)` };
      }
      const fpExt = parseExtendedParamLoc(chosenReg);
      if (isStackParamLoc(fpExt)) {
        const reqSort = extendedStackLocSort(fpExt);
        if (reqSort !== p.sort) {
          return { ok: false, code: "prove-invalid-bindings", message: `float param '${p.name}': '${chosenReg}' requires a ${String(reqSort)} parameter` };
        }
        const sw = extendedStackLocWidth(fpExt) as 1 | 4 | 8;
        const overlap = findOverlappingStackSpan(usedParamStackSpans, fpExt.disp, fpExt.disp + sw);
        if (overlap !== null) {
          return { ok: false, code: "prove-duplicate-reg-binding", message: `stack location '${chosenReg}' overlaps parameters ('${overlap}' and '${p.name}')` };
        }
        usedParamStackSpans.push({ lo: fpExt.disp, hi: fpExt.disp + sw, name: p.name });
        usedParamBases.set(fpExt.key, p.name);
        paramBindings.set(p.name, { reg: chosenReg, minusReg: null });
        continue;
      }
      const fm = chosenReg.match(/^[sdv](\d+)$/);
      if (fm === null || Number(fm[1]) > 31) {
        return { ok: false, code: "prove-invalid-bindings", message: `float param '${p.name}': invalid FP register '${chosenReg}'` };
      }
      const vBase = "v" + String(Number(fm[1]));
      const prev = usedParamBases.get(vBase);
      if (prev !== undefined) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `FP register '${vBase}' is bound to multiple parameters ('${prev}' and '${p.name}')` };
      }
      usedParamBases.set(vBase, p.name);
      paramBindings.set(p.name, { reg: chosenReg, minusReg: null });
      continue;
    }
    const pSort: SpecSort = p.kind === "int" ? p.sort : "u64";
    const gprSlot = nextGprParamIdx;
    nextGprParamIdx += 1;
    const hintBinding = hintParamMap.get(p.name);
    let chosenReg: string;
    let minusReg: string | null = null;

    if (p.abiReg !== undefined) {
      if (hintBinding !== undefined && hintBinding.minusReg !== null) {
        return {
          ok: false,
          code: "prove-contract-reg-conflict",
          message: `param '${p.name}': 'minus_reg' cannot be applied to a parameter the contract pins to '${p.abiReg}'`,
        };
      }
      const contractBase = canonicalArm64RegBase(p.abiReg);
      if (contractBase === null) {
        return { ok: false, code: "prove-invalid-bindings", message: `unsupported contract register '${p.abiReg}' for param '${p.name}'` };
      }
      const expectedReg = arm64SubRegForSort(contractBase, pSort);
      if (hintBinding !== undefined && hintBinding.reg !== expectedReg) {
        return {
          ok: false,
          code: "prove-contract-reg-conflict",
          message: `hint register '${hintBinding.reg}' conflicts with contract register '${expectedReg}' (from '${p.abiReg}') for param '${p.name}'`,
        };
      }
      chosenReg = expectedReg;
    } else if (hintBinding !== undefined) {
      chosenReg = hintBinding.reg;
      minusReg = hintBinding.minusReg;
    } else if (gprSlot < ABI_PARAM_REGS.length) {
      chosenReg = arm64SubRegForSort(ABI_PARAM_REGS[gprSlot] as string, pSort);
    } else {
      if (nextStackDisp > 4096) {
        return {
          ok: false,
          code: "prove-abi-overflow",
          message: `param '${p.name}' at index ${String(i)} exceeds the 4096-byte AAPCS64 stack argument ceiling`,
        };
      }
      chosenReg =
        (pSort === "u8" ? "stack:+" : pSort === "u32" ? "stack_u32:+" : "stack_u64:+") + String(nextStackDisp);
      nextStackDisp += 8;
    }

    const chosenArmExt = parseExtendedParamLoc(chosenReg);
    if (isStackParamLoc(chosenArmExt)) {
      const reqSort = extendedStackLocSort(chosenArmExt);
      if (pSort !== reqSort) {
        return { ok: false, code: "prove-invalid-bindings", message: `param '${p.name}': '${chosenReg}' requires a ${String(reqSort)} parameter` };
      }
      if (minusReg !== null) {
        return { ok: false, code: "prove-invalid-bindings", message: `param '${p.name}': 'minus_reg' cannot be used with '${chosenReg}'` };
      }
      const sw = extendedStackLocWidth(chosenArmExt) as 1 | 4 | 8;
      const overlap = findOverlappingStackSpan(usedParamStackSpans, chosenArmExt.disp, chosenArmExt.disp + sw);
      if (overlap !== null) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `stack location '${chosenReg}' overlaps parameters ('${overlap}' and '${p.name}')` };
      }
      usedParamStackSpans.push({ lo: chosenArmExt.disp, hi: chosenArmExt.disp + sw, name: p.name });
      usedParamBases.set(chosenArmExt.key, p.name);
      paramBindings.set(p.name, { reg: chosenReg, minusReg: null });
      continue;
    }

    const sortCheck = validateArm64LocForSort(chosenReg, pSort, false);
    if (!sortCheck.ok) {
      return { ok: false, code: "prove-invalid-bindings", message: `param '${p.name}': ${sortCheck.message}` };
    }
    const base = canonicalArm64RegBase(chosenReg) as string;
    if (minusReg !== null) {
      if (p.kind !== "int" || p.sort !== "u64") {
        return { ok: false, code: "prove-invalid-bindings", message: `param '${p.name}': a 'minus_reg' binding needs a u64 integer parameter` };
      }
      const minusCheck = validateArm64LocForSort(minusReg, "u64", false);
      const minusBase = canonicalArm64RegBase(minusReg);
      if (!minusCheck.ok || minusBase === null) {
        return { ok: false, code: "prove-invalid-bindings", message: `param '${p.name}': invalid 'minus_reg' '${minusReg}'` };
      }
      if (minusBase === base) {
        return { ok: false, code: "prove-invalid-bindings", message: `param '${p.name}': 'minus_reg' must differ from 'reg'` };
      }
      deltaEdges.set(base, minusBase);
    }
    const prev = usedParamBases.get(base);
    if (prev !== undefined) {
      return {
        ok: false,
        code: "prove-duplicate-reg-binding",
        message: `architectural register '${base}' is bound to multiple parameters ('${prev}' and '${p.name}')`,
      };
    }
    usedParamBases.set(base, p.name);
    paramBindings.set(p.name, { reg: chosenReg, minusReg });
  }
  const cycleReg = findDeltaRegCycle(deltaEdges);
  if (cycleReg !== null) {
    return { ok: false, code: "prove-invalid-bindings", message: `cyclic 'minus_reg' delta bindings involving register '${cycleReg}'` };
  }

  const retBindings = new Map<string, Arm64RetBinding>();
  const usedRetLocs = new Map<string, string>();
  const usedRetStackSpans: { lo: number; hi: number; name: string }[] = [];
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    if (r.sort === "f32" || r.sort === "f64" || r.sort === "vec4f" || r.sort === "vec2d" || r.sort === "v128") {
      if (retExprs.has(r.name)) continue;
      const hintBinding = hintRetMap.get(r.name);
      const chosenLoc = r.abiReg ?? (hintBinding !== undefined ? hintBinding.loc : (r.sort === "vec4f" || r.sort === "vec2d" || r.sort === "v128" ? "v0" : r.sort === "f32" ? "s0" : "d0"));
      const retFpExt = parseExtendedParamLoc(chosenLoc);
      if (isStackParamLoc(retFpExt)) {
        const reqSort = extendedStackLocSort(retFpExt);
        if (reqSort !== r.sort) {
          return { ok: false, code: "prove-invalid-bindings", message: `float result '${r.name}': '${chosenLoc}' requires a ${String(reqSort)} result` };
        }
        const sw = extendedStackLocWidth(retFpExt) as 1 | 4 | 8;
        const overlap = findOverlappingStackSpan(usedRetStackSpans, retFpExt.disp, retFpExt.disp + sw);
        if (overlap !== null) {
          return { ok: false, code: "prove-duplicate-reg-binding", message: `return stack location '${chosenLoc}' overlaps results ('${overlap}' and '${r.name}')` };
        }
        usedRetStackSpans.push({ lo: retFpExt.disp, hi: retFpExt.disp + sw, name: r.name });
        usedRetLocs.set(retFpExt.key, r.name);
        retBindings.set(r.name, { loc: chosenLoc, minusParam: null });
        continue;
      }
      const fm = chosenLoc.match(/^[sdv](\d+)$/);
      if (fm === null || Number(fm[1]) > 31) {
        return { ok: false, code: "prove-invalid-bindings", message: `float result '${r.name}': invalid FP register '${chosenLoc}'` };
      }
      const vBase = "v" + String(Number(fm[1]));
      const prev = usedRetLocs.get(vBase);
      if (prev !== undefined) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `FP return register '${vBase}' bound to multiple results ('${prev}' and '${r.name}')` };
      }
      usedRetLocs.set(vBase, r.name);
      retBindings.set(r.name, { loc: chosenLoc, minusParam: null });
      continue;
    }
    if (retExprs.has(r.name)) {
      if (r.abiReg !== undefined) {
        return { ok: false, code: "prove-contract-reg-conflict", message: `ret_exprs['${r.name}'] conflicts with contract register '${r.abiReg}'` };
      }
      if (hintRetMap.has(r.name)) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `result '${r.name}' cannot appear in both ret_bindings and ret_exprs` };
      }
      continue;
    }
    const hintBinding = hintRetMap.get(r.name);
    let chosenLoc: string;
    let minusParam: string | null = null;

    if (r.abiReg !== undefined) {
      if (hintBinding !== undefined && hintBinding.minusParam !== null) {
        return {
          ok: false,
          code: "prove-contract-reg-conflict",
          message: `result '${r.name}': 'minus_param' cannot be applied to a result the contract pins to '${r.abiReg}'`,
        };
      }
      const contractBase = canonicalArm64RegBase(r.abiReg);
      if (contractBase === null) {
        return { ok: false, code: "prove-invalid-bindings", message: `unsupported contract return register '${r.abiReg}' for result '${r.name}'` };
      }
      const expectedLoc = arm64SubRegForSort(contractBase, r.sort);
      if (hintBinding !== undefined && hintBinding.loc !== expectedLoc) {
        return {
          ok: false,
          code: "prove-contract-reg-conflict",
          message: `hint return location '${hintBinding.loc}' conflicts with contract register '${expectedLoc}' (from '${r.abiReg}') for result '${r.name}'`,
        };
      }
      chosenLoc = expectedLoc;
    } else if (hintBinding !== undefined) {
      chosenLoc = hintBinding.loc;
      minusParam = hintBinding.minusParam;
    } else if (r.sort === "bool") {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `bool result '${r.name}' requires an explicit NZCV flag ret_binding (n, z, c, v, nf, zf, cf, vf)`,
      };
    } else if (i < ABI_RET_REGS.length) {
      chosenLoc = arm64SubRegForSort(ABI_RET_REGS[i] as string, r.sort);
    } else {
      return {
        ok: false,
        code: "prove-abi-overflow",
        message: `result '${r.name}' at index ${String(i)} exceeds the ${String(ABI_RET_REGS.length)} AAPCS64 return registers and has no explicit ret_binding`,
      };
    }

    const retArmExt = parseExtendedParamLoc(chosenLoc);
    const reqRetStackSort = isStackParamLoc(retArmExt) ? extendedStackLocSort(retArmExt) : null;
    const retCheck =
      reqRetStackSort !== null && retArmExt !== null
        ? r.sort === reqRetStackSort
          ? { ok: true as const, key: retArmExt.key }
          : { ok: false as const, message: `'${chosenLoc}' requires a ${reqRetStackSort} result` }
        : validateArm64LocForSort(chosenLoc, r.sort, true);
    if (!retCheck.ok) {
      return { ok: false, code: "prove-invalid-bindings", message: `result '${r.name}': ${retCheck.message}` };
    }
    if (isStackParamLoc(retArmExt)) {
      const sw = extendedStackLocWidth(retArmExt) as 1 | 4 | 8;
      const overlap = findOverlappingStackSpan(usedRetStackSpans, retArmExt.disp, retArmExt.disp + sw);
      if (overlap !== null) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `return stack location '${chosenLoc}' overlaps results ('${overlap}' and '${r.name}')` };
      }
      usedRetStackSpans.push({ lo: retArmExt.disp, hi: retArmExt.disp + sw, name: r.name });
    }
    if (minusParam !== null) {
      if (r.sort !== "u64" || canonicalArm64Flag(chosenLoc) !== null) {
        return { ok: false, code: "prove-invalid-bindings", message: `result '${r.name}': a 'minus_param' binding needs a u64 register result` };
      }
      if (!paramBindings.has(minusParam)) {
        return { ok: false, code: "prove-invalid-bindings", message: `result '${r.name}': 'minus_param' names undeclared param '${minusParam}'` };
      }
    }
    const prevRet = usedRetLocs.get(retCheck.key);
    if (prevRet !== undefined) {
      return {
        ok: false,
        code: "prove-duplicate-reg-binding",
        message: `return location '${chosenLoc}' is bound to multiple results ('${prevRet}' and '${r.name}')`,
      };
    }
    usedRetLocs.set(retCheck.key, r.name);
    retBindings.set(r.name, { loc: chosenLoc, minusParam });
  }

  return { ok: true, paramBindings, retBindings, retExprs };
}

/**
 * Resolves the exact parameter and return register/stack bindings that `emitArm64ProofVcs`
 * uses for `(spec, hints)` so native receipts can seal and verify them against ABI mismatches.
 */
export function resolveArm64Bindings(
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
    const pb = b.paramBindings.get(p.name);
    if (pb === undefined) continue;
    regBindings.push(
      pb.minusReg !== null ? { param: p.name, reg: pb.reg, minus_reg: pb.minusReg } : { param: p.name, reg: pb.reg },
    );
  }
  const retBindings: { result: string; loc: string; minus_param?: string }[] = [];
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    const rb = b.retBindings.get(r.name);
    if (rb === undefined) continue;
    retBindings.push(
      rb.minusParam !== null ? { result: r.name, loc: rb.loc, minus_param: rb.minusParam } : { result: r.name, loc: rb.loc },
    );
  }
  return { reg_bindings: regBindings, ret_bindings: retBindings };
}

function arm64StaticSuccs(
  off: number,
  insnMap: Map<number, DecodedInsn>,
  fragmentExits: ReadonlySet<number>,
  calleeCtx: Arm64CalleeExecCtx | null,
  jtCtx: Arm64SmtJumpTableCtx | null,
): number[] {
  const ins = insnMap.get(off);
  if (ins === undefined) return [];
  const nextOff = off + 4;
  if (ins.branchKind === "ret") return [];
  if (ins.branchKind === "jmp") {
    if (ins.branchTarget !== null) {
      if (fragmentExits.has(ins.branchTarget)) return [];
      if (calleeCtx !== null && !insnMap.has(ins.branchTarget)) {
        const summary = calleeCtx.byTarget.get(ins.branchTarget);
        if (summary !== undefined && summary.tailCall === true) return [];
      }
      return [ins.branchTarget];
    }
    const tbl = jtCtx?.tablesByJmpOffset.get(off);
    if (tbl !== undefined) {
      const seen = new Set<number>();
      const out: number[] = [];
      for (let k = 0; k < tbl.targetOffsets.length; k++) {
        const tg = tbl.targetOffsets[k] as number;
        if (!seen.has(tg)) {
          seen.add(tg);
          out.push(tg);
        }
      }
      return out;
    }
    return [];
  }
  if (ins.branchKind === "jcc") {
    const out: number[] = [];
    if (!fragmentExits.has(nextOff)) out.push(nextOff);
    if (ins.branchTarget !== null && ins.branchTarget !== nextOff && !fragmentExits.has(ins.branchTarget)) {
      out.push(ins.branchTarget);
    }
    return out;
  }
  return fragmentExits.has(nextOff) ? [] : [nextOff];
}

function mergeArm64StateGroup(
  states: readonly Arm64SymState[],
  witnessSink: Arm64MergedBranchWitness[],
): { ok: true; state: Arm64SymState } | { ok: false; code: string; message: string } {
  if (states.length === 1) return { ok: true, state: states[0] as Arm64SymState };
  const k = states.length;
  const first = states[0] as Arm64SymState;
  const paths: (readonly string[])[] = [];
  for (let i = 0; i < k; i++) paths.push((states[i] as Arm64SymState).path);
  const commonPathLen = commonStringPrefixLen(paths);
  const commonPath = first.path.slice(0, commonPathLen);

  const declSet = new Set<string>();
  const mergedDecls: string[] = [];
  const defSet = new Set<string>();
  const mergedDefs: string[] = [];
  const roSet = new Set<string>();
  const mergedRo: string[] = [];
  const mergedCache = new Map<string, string>();
  for (let i = 0; i < k; i++) {
    const s = states[i] as Arm64SymState;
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
    for (const [ck, cv] of s.termCache.entries()) {
      if (!mergedCache.has(ck)) mergedCache.set(ck, cv);
    }
  }

  const merged = cloneState(first);
  merged.decls = mergedDecls;
  merged.defs = mergedDefs;
  merged.rodataLemmas = mergedRo;
  merged.termCache = mergedCache;
  merged.path = commonPath.slice();

  const guards: string[] = [];
  const rems: (readonly string[])[] = [];
  let anyEmptyRem = false;
  for (let i = 0; i < k; i++) {
    const rem = (states[i] as Arm64SymState).path.slice(commonPathLen);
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

  // Merge GPRs, NEON vectors, memory array, and PSTATE NZCV flags.
  for (let r = 0; r < ARM64_REG64.length; r++) {
    const reg = ARM64_REG64[r] as string;
    if (ARM64_FORBIDDEN_REGS.indexOf(reg) >= 0) continue;
    const vals: string[] = [];
    for (let i = 0; i < k; i++) vals.push((states[i] as Arm64SymState).regs.get(reg) as string);
    const iteRes = buildCompactIteFromGuards(guards, vals);
    merged.regs.set(reg, iteRes.allSame ? iteRes.value : bindBv(merged, 64, iteRes.expr));
  }
  if (merged.vecs !== null) {
    for (let v = 0; v < ARM64_REG_V.length; v++) {
      const vn = ARM64_REG_V[v] as string;
      const vals: string[] = [];
      for (let i = 0; i < k; i++) vals.push(((states[i] as Arm64SymState).vecs as Map<string, string>).get(vn) as string);
      const iteRes = buildCompactIteFromGuards(guards, vals);
      merged.vecs.set(vn, iteRes.allSame ? iteRes.value : bindBv(merged, 128, iteRes.expr));
    }
  }
  {
    const memVals: string[] = [];
    for (let i = 0; i < k; i++) memVals.push((states[i] as Arm64SymState).mem);
    const iteRes = buildCompactIteFromGuards(guards, memVals);
    if (iteRes.allSame) {
      merged.mem = iteRes.value;
    } else {
      let hoistedMem: string | null = null;
      if (k === 2) {
        const defMap = new Map<string, string>();
        for (let di = 0; di < merged.defs.length; di++) {
          const d = merged.defs[di] as string;
          if (!d.startsWith("(= m_") || !d.endsWith(")")) continue;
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
  const mergeFlag = (pick: (s: Arm64SymState) => string): string => {
    const vals: string[] = [];
    for (let i = 0; i < k; i++) vals.push(pick(states[i] as Arm64SymState));
    const iteRes = buildCompactIteFromGuards(guards, vals);
    return iteRes.allSame ? iteRes.value : bindBool(merged, iteRes.expr);
  };
  merged.nf = mergeFlag((s) => s.nf);
  merged.zf = mergeFlag((s) => s.zf);
  merged.cf = mergeFlag((s) => s.cf);
  merged.vf = mergeFlag((s) => s.vf);

  const declEnd = merged.decls.length;
  const defEnd = merged.defs.length;
  const roEnd = merged.rodataLemmas.length;

  const memLists: (readonly RecordedArm64MemAccess[])[] = [];
  for (let i = 0; i < k; i++) memLists.push((states[i] as Arm64SymState).memAccesses);
  const commonMemLen = commonRefPrefixLen(memLists);
  merged.memAccesses = first.memAccesses.slice(0, commonMemLen);
  const seenMemAcc = new Set<RecordedArm64MemAccess>(merged.memAccesses);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as Arm64SymState).memAccesses;
    for (let j = commonMemLen; j < arr.length; j++) {
      const acc = arr[j] as RecordedArm64MemAccess;
      if (seenMemAcc.has(acc)) continue;
      seenMemAcc.add(acc);
      merged.memAccesses.push({ ...acc, declCount: declEnd, defCount: defEnd });
    }
  }

  const spLists: (readonly RecordedArm64SpAlign[])[] = [];
  for (let i = 0; i < k; i++) spLists.push((states[i] as Arm64SymState).spAlignChecks);
  const commonSpLen = commonRefPrefixLen(spLists);
  merged.spAlignChecks = first.spAlignChecks.slice(0, commonSpLen);
  const seenSp = new Set<RecordedArm64SpAlign>(merged.spAlignChecks);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as Arm64SymState).spAlignChecks;
    for (let j = commonSpLen; j < arr.length; j++) {
      const sc = arr[j] as RecordedArm64SpAlign;
      if (seenSp.has(sc)) continue;
      seenSp.add(sc);
      merged.spAlignChecks.push({ ...sc, declCount: declEnd, defCount: defEnd });
    }
  }

  const retLists: (readonly RecordedArm64RetCheck[])[] = [];
  for (let i = 0; i < k; i++) retLists.push((states[i] as Arm64SymState).retChecks);
  const commonRetLen = commonRefPrefixLen(retLists);
  merged.retChecks = first.retChecks.slice(0, commonRetLen);
  const seenRet = new Set<RecordedArm64RetCheck>(merged.retChecks);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as Arm64SymState).retChecks;
    for (let j = commonRetLen; j < arr.length; j++) {
      const rc = arr[j] as RecordedArm64RetCheck;
      if (seenRet.has(rc)) continue;
      seenRet.add(rc);
      merged.retChecks.push({ ...rc, declCount: declEnd, defCount: defEnd });
    }
  }

  const jtLists: (readonly RecordedArm64JumpTableCheck[])[] = [];
  for (let i = 0; i < k; i++) jtLists.push((states[i] as Arm64SymState).jumpTableChecks);
  const commonJtLen = commonRefPrefixLen(jtLists);
  merged.jumpTableChecks = first.jumpTableChecks.slice(0, commonJtLen);
  const seenJt = new Set<RecordedArm64JumpTableCheck>(merged.jumpTableChecks);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as Arm64SymState).jumpTableChecks;
    for (let j = commonJtLen; j < arr.length; j++) {
      const jc = arr[j] as RecordedArm64JumpTableCheck;
      if (seenJt.has(jc)) continue;
      seenJt.add(jc);
      merged.jumpTableChecks.push({ ...jc, declCount: declEnd, defCount: defEnd, roLemmaCount: roEnd });
    }
  }

  const apLists: (readonly RecordedArm64ArmPrefix[])[] = [];
  for (let i = 0; i < k; i++) apLists.push((states[i] as Arm64SymState).armPrefixes);
  const commonApLen = commonRefPrefixLen(apLists);
  merged.armPrefixes = first.armPrefixes.slice(0, commonApLen);
  const seenAp = new Set<RecordedArm64ArmPrefix>(merged.armPrefixes);
  for (let i = 0; i < k; i++) {
    const arr = (states[i] as Arm64SymState).armPrefixes;
    for (let j = commonApLen; j < arr.length; j++) {
      const ap = arr[j] as RecordedArm64ArmPrefix;
      if (seenAp.has(ap)) continue;
      seenAp.add(ap);
      merged.armPrefixes.push({ ...ap, declCount: declEnd, defCount: defEnd });
    }
  }

  const insnLists: (readonly number[])[] = [];
  const armLists: (readonly ProofPathArm[])[] = [];
  for (let i = 0; i < k; i++) {
    insnLists.push((states[i] as Arm64SymState).visitedInsns);
    armLists.push((states[i] as Arm64SymState).takenArms);
  }
  const commonInsnsLen = commonRefPrefixLen(insnLists);
  const commonArmsLen = commonRefPrefixLen(armLists);
  merged.visitedInsns = first.visitedInsns.slice(0, commonInsnsLen);
  merged.takenArms = first.takenArms.slice(0, commonArmsLen);
  for (let i = 0; i < k; i++) {
    const s = states[i] as Arm64SymState;
    const bInsns = s.visitedInsns.slice(commonInsnsLen);
    const bArms = s.takenArms.slice(commonArmsLen);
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
      message: `symbolic term size exceeded budget during ARM64 CFG join-point merge`,
    };
  }
  return { ok: true, state: merged };
}

function mergeArm64Bucket(
  states: readonly Arm64SymState[],
  witnessSink: Arm64MergedBranchWitness[],
): { ok: true; merged: Arm64SymState[] } | { ok: false; code: string; message: string } {
  if (states.length <= 1) return { ok: true, merged: states.slice() };
  const byKey = new Map<string, Arm64SymState[]>();
  const keyOrder: string[] = [];
  for (let i = 0; i < states.length; i++) {
    const s = states[i] as Arm64SymState;
    const key = s.overApproximated
      ? "approx:" + String(i)
      : (s.vecs !== null ? "1" : "0") + ":" +
        s.pac.key + ":" + s.pac.signedSym + ":" + s.pac.origX30 + ":" + s.pac.origSp + ":" +
        (s.allowFp === true ? "1" : "0") + ":" + (s.fpRoundingMode ?? "");
    let grp = byKey.get(key);
    if (grp === undefined) {
      grp = [s];
      byKey.set(key, grp);
      keyOrder.push(key);
    } else {
      grp.push(s);
    }
  }
  const out: Arm64SymState[] = [];
  for (let i = 0; i < keyOrder.length; i++) {
    const grp = byKey.get(keyOrder[i] as string) as Arm64SymState[];
    const res = mergeArm64StateGroup(grp, witnessSink);
    if (!res.ok) return res;
    out.push(res.state);
  }
  return { ok: true, merged: out };
}

function runAcyclic(
  insnMap: Map<number, DecodedInsn>,
  codeBytes: readonly number[],
  start: Arm64SymState,
  stopOffsets: Set<number>,
  fragmentExits: ReadonlySet<number> = new Set<number>(),
  calleeCtx: Arm64CalleeExecCtx | null = null,
  jtCtx: Arm64SmtJumpTableCtx | null = null,
):
  | {
      ok: true;
      exits: Arm64SymState[];
      unconditionalInsns: number[];
      mergedBranchWitnesses: Arm64MergedBranchWitness[];
    }
  | { ok: false; code: string; message: string } {
  const codeLen = codeBytes.length;
  const unconditionalInsns: number[] = [];
  const mergedBranchWitnesses: Arm64MergedBranchWitness[] = [];

  if (start.loc.kind === "at") {
    const dag = analyzeAcyclicCfg(
      start.loc.offset,
      (off) => arm64StaticSuccs(off, insnMap, fragmentExits, calleeCtx, jtCtx),
      (off) => stopOffsets.has(off) || fragmentExits.has(off),
      MAX_PATH_STATES,
    );
    if (dag.isDag && dag.pathCount > MAX_PATH_STATES) {
      const rankOf = dag.topoRank;
      const buckets = new Map<number, { states: Arm64SymState[]; maxSteps: number }>();
      const stopBuckets = new Map<number, Arm64SymState[]>();
      const returnedBucket: Arm64SymState[] = [];
      buckets.set(start.loc.offset, { states: [cloneState(start)], maxSteps: 0 });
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
        const entry = buckets.get(bestOff) as { states: Arm64SymState[]; maxSteps: number };
        buckets.delete(bestOff);
        queuedStates -= entry.states.length;

        const mergedRes = mergeArm64Bucket(entry.states, mergedBranchWitnesses);
        if (!mergedRes.ok) return mergedRes;
        const activeList = mergedRes.merged;

        for (let ai = 0; ai < activeList.length; ai++) {
          const st = activeList[ai] as Arm64SymState;
          const off = bestOff;
          if (off < 0 || off >= codeLen || (off & 3) !== 0) {
            return {
              ok: false,
              code: "prove-invalid-target",
              message: `execution target ${String(off)} is outside routine slice [0, ${String(codeLen)}) or unaligned`,
            };
          }
          if (entry.maxSteps >= MAX_ACYCLIC_STEPS) {
            return {
              ok: false,
              code: "prove-step-limit",
              message: `acyclic symbolic execution exceeded ${String(MAX_ACYCLIC_STEPS)} steps near offset 0x${off.toString(16)} (add an intermediate cutpoint in proof.json)`,
            };
          }
          const ins = insnMap.get(off);
          if (ins === undefined) {
            return {
              ok: false,
              code: "prove-invalid-target",
              message: `branch target 0x${off.toString(16)} does not land on a decoded instruction`,
            };
          }
          if (!st.overApproximated) {
            st.visitedInsns.push(off);
            if (st.path.length === 0) unconditionalInsns.push(off);
          }
          const word = readArm64Word(codeBytes, off);
          const stepped = stepArm64Insn(st, ins, word, codeBytes, calleeCtx, jtCtx);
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
            const ns = stepped.next[i] as Arm64SymState;
            if (ns.loc.kind === "returned") {
              returnedBucket.push(ns);
              continue;
            }
            const nextOff = ns.loc.offset;
            if (fragmentExits.has(nextOff)) {
              ns.loc = { kind: "returned" };
              returnedBucket.push(ns);
              continue;
            }
            if (nextOff < 0 || nextOff >= codeLen || (nextOff & 3) !== 0) {
              return {
                ok: false,
                code: "prove-invalid-target",
                message: `execution target ${String(nextOff)} is outside routine slice [0, ${String(codeLen)}) or unaligned`,
              };
            }
            if (stopOffsets.has(nextOff)) {
              if (!ns.overApproximated) {
                ns.visitedInsns.push(nextOff);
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

      const exits: Arm64SymState[] = [];
      if (returnedBucket.length > 0) {
        const retMerged = mergeArm64Bucket(returnedBucket, mergedBranchWitnesses);
        if (!retMerged.ok) return retMerged;
        for (let i = 0; i < retMerged.merged.length; i++) exits.push(retMerged.merged[i] as Arm64SymState);
      }
      for (const [, sb] of stopBuckets.entries()) {
        const stopMerged = mergeArm64Bucket(sb, mergedBranchWitnesses);
        if (!stopMerged.ok) return stopMerged;
        for (let i = 0; i < stopMerged.merged.length; i++) exits.push(stopMerged.merged[i] as Arm64SymState);
      }
      return { ok: true, exits, unconditionalInsns, mergedBranchWitnesses };
    }
  }

  const work: { st: Arm64SymState; steps: number; seen: Set<number> }[] = [{ st: cloneState(start), steps: 0, seen: new Set<number>() }];
  const exits: Arm64SymState[] = [];
  while (work.length > 0) {
    const item = work.pop() as { st: Arm64SymState; steps: number; seen: Set<number> };
    const st = item.st;
    if (st.loc.kind === "returned") {
      exits.push(st);
      continue;
    }
    const off = st.loc.offset;
    if (item.steps > 0 && fragmentExits.has(off)) {
      st.loc = { kind: "returned" };
      exits.push(st);
      continue;
    }
    if (off < 0 || off >= codeLen || (off & 3) !== 0) {
      return {
        ok: false,
        code: "prove-invalid-target",
        message: `execution target ${String(off)} is outside routine slice [0, ${String(codeLen)}) or unaligned`,
      };
    }
    if (item.steps > 0 && stopOffsets.has(off)) {
      if (!st.overApproximated) {
        st.visitedInsns.push(off);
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
    const ins = insnMap.get(off);
    if (ins === undefined) {
      return {
        ok: false,
        code: "prove-invalid-target",
        message: `branch target 0x${off.toString(16)} does not land on a decoded instruction`,
      };
    }
    if (!st.overApproximated) {
      st.visitedInsns.push(off);
      if (st.path.length === 0) unconditionalInsns.push(off);
    }
    const nextSeen = new Set<number>(item.seen);
    nextSeen.add(off);
    const word = readArm64Word(codeBytes, off);
    const stepped = stepArm64Insn(st, ins, word, codeBytes, calleeCtx, jtCtx);
    if (!stepped.ok) return stepped;
    if (st.termBudget.remaining < 0) {
      return {
        ok: false,
        code: "prove-term-budget",
        message: `symbolic term size exceeded ${String(MAX_TERM_CHARS)} chars near offset 0x${off.toString(16)}`,
      };
    }
    for (let i = 0; i < stepped.next.length; i++) {
      work.push({ st: stepped.next[i] as Arm64SymState, steps: item.steps + 1, seen: nextSeen });
      if (work.length + exits.length > MAX_PATH_STATES) {
        return {
          ok: false,
          code: "prove-path-limit",
          message: `symbolic path count exceeded ${String(MAX_PATH_STATES)} (add cutpoint hints in proof.json)`,
        };
      }
    }
  }
  return { ok: true, exits, unconditionalInsns, mergedBranchWitnesses };
}

function makeVc(
  name: string,
  kind: SmtVcKind,
  lines: string[],
  qfPartsLines?: string[][],
  refuteLines?: string[],
  exactConjunctSplit?: boolean,
): SmtVc | null {
  const smt2 = lines.join("\n") + "\n";
  if (smt2.length > MAX_VC_CHARS) return null;
  let qfSmt2: string | undefined = undefined;
  let qfParts: string[] | undefined = undefined;
  if (qfPartsLines !== undefined && qfPartsLines.length > 0) {
    const rendered: string[] = [];
    let allFit = true;
    for (let i = 0; i < qfPartsLines.length; i++) {
      const q = (qfPartsLines[i] as string[]).join("\n") + "\n";
      if (q.length > MAX_VC_CHARS) {
        allFit = false;
        break;
      }
      rendered.push(q);
    }
    if (allFit) {
      if (rendered.length === 1) {
        qfSmt2 = rendered[0];
      } else {
        qfParts = rendered;
      }
    }
  }
  let refuteSmt2: string | undefined = undefined;
  if (refuteLines !== undefined) {
    const r = refuteLines.join("\n") + "\n";
    if (r.length <= MAX_VC_CHARS) refuteSmt2 = r;
  }
  return { name, kind, smt2, qfSmt2, qfParts, exactConjunctSplit: exactConjunctSplit === true && qfParts !== undefined ? true : undefined, refuteSmt2, sha256: sha256Text(smt2) };
}

type FoldAxiomInfo = {
  fnName: string;
  cntTerm: string;
  stepIdx: string;
  baseAssert: string;
  stepBody: string;
};

function buildFoldRefuteLines(lines: readonly string[], foldInfos: readonly FoldAxiomInfo[]): string[] | undefined {
  if (foldInfos.length === 0 || lines.length === 0) return undefined;
  const out = lines.slice(0, lines.length - 1);
  for (let i = 0; i < foldInfos.length; i++) {
    const info = foldInfos[i] as FoldAxiomInfo;
    out.push("(assert (bvule " + info.cntTerm + " #x0000000000000002))");
  }
  out.push(lines[lines.length - 1] as string);
  return out;
}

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

function routineUsesNeon(insns: readonly DecodedInsn[]): boolean {
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i] as DecodedInsn;
    if (ins.opClass.startsWith("neon_")) return true;
    if (ins.opClass === "ldr_lit" && ins.dstReg !== null) {
      const c = ins.dstReg.charAt(0);
      if (c === "s" || c === "d" || c === "q" || c === "v") return true;
    }
  }
  return false;
}

/**
 * The assumption that two declared spans do not overlap.
 *
 * An empty span covers no byte, so a zero length on either side satisfies the pair whatever the
 * addresses are: a pointer with no bytes may sit inside the other span. The contract semantics
 * say exactly that (`test/experimental/fixtures` cases and `eval.ts` skip the check when either
 * length is zero), so both zero-length disjuncts belong in the assumption. Without them the
 * ordering would exclude valid inputs, and a leaf that misbehaves only when an empty pointer
 * aliases inside the other span could be proved from an assumption its author never made.
 */
function disjointPairAssertion(baseA: string, spanA: string, baseB: string, spanB: string): string {
  return (
    "(or (= " + spanA + " " + bv64Int(0) + ") (= " + spanB + " " + bv64Int(0) + ")" +
    " (bvule (bvadd " + baseA + " " + spanA + ") " + baseB + ")" +
    " (bvule (bvadd " + baseB + " " + spanB + ") " + baseA + "))"
  );
}

function arm64ByteSpanRefToU64Expr(ref: SpecByteSpanRef, params: readonly SpecParam[]): SpecExpr {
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

export function emitArm64ProofVcs(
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

  const decoded = decodeArm64Leaf(bytes);
  if (!decoded.ok) {
    return { ok: false, code: "prove-decode-failed", message: decoded.message };
  }
  const insnMap = new Map<number, DecodedInsn>();
  for (let i = 0; i < decoded.insns.length; i++) {
    const ins = decoded.insns[i] as DecodedInsn;
    insnMap.set(ins.offset, ins);
  }
  if (!insnMap.has(0)) {
    return { ok: false, code: "prove-decode-failed", message: "no instruction at offset 0" };
  }

  let smtJtCtx: Arm64SmtJumpTableCtx | null = null;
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
    const discovered = discoverJumpTables(decoded.insns, indexOf, bytes.length, jumpTableCtx, AARCH64_ARCH);
    if (discovered.ok === false) {
      return {
        ok: false,
        code: "prove-unmodeled-insn",
        message: discovered.violation.message,
      };
    }
    if (discovered.tables.length > MAX_ARM64_JT_SITES) {
      return {
        ok: false,
        code: "prove-term-budget",
        message: `routine has ${String(discovered.tables.length)} jump-table dispatch sites, exceeding SMT limit of ${String(MAX_ARM64_JT_SITES)}`,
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
      if (totalPinnedBytes + byteLen > MAX_ARM64_JT_PINNED_BYTES) {
        return {
          ok: false,
          code: "prove-term-budget",
          message: `aggregate jump-table bytes (${String(totalPinnedBytes + byteLen)}) exceed SMT pinning budget of ${String(MAX_ARM64_JT_PINNED_BYTES)} bytes`,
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
    // Expose standalone read-only constant regions for `adr`/`adrp` rodata loads without jump tables,
    // pinning concrete bytes up to the deterministic `MAX_ARM64_JT_PINNED_BYTES` budget.
    for (let r = 0; r < jumpTableCtx.roRegions.length; r++) {
      const reg = jumpTableCtx.roRegions[r]!;
      if (reg.bytes.length === 0) continue;
      const spanKey = String(reg.va) + ":" + String(reg.bytes.length);
      if (seenTableSpans.has(spanKey)) continue;
      if (totalPinnedBytes + reg.bytes.length <= MAX_ARM64_JT_PINNED_BYTES) {
        seenTableSpans.add(spanKey);
        totalPinnedBytes += reg.bytes.length;
        const slice: number[] = [];
        for (let b = 0; b < reg.bytes.length; b++) slice.push(reg.bytes[b] as number);
        roTables.push({ va: reg.va, entrySize: 1, bytes: slice });
      }
    }
    smtJtCtx = { codeVa: jumpTableCtx.codeVa, isPie: jumpTableCtx.isPie === true, tablesByJmpOffset };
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
      if (
        di.offset + di.length === bytes.length &&
        di.opName !== "ret" &&
        di.opName !== "retaa" &&
        di.opName !== "retab" &&
        di.opName !== "b"
      ) {
        reachableExternalTargets.add(bytes.length);
      }
    }
    for (let i = 0; i < fragmentExits.length; i++) {
      const eo = fragmentExits[i] as number;
      if (eo >= 0 && eo < bytes.length) {
        return {
          ok: false,
          code: "prove-invalid-exit-offset",
          message: `fragment exit offset 0x${eo.toString(16)} is inside routine slice [0, 0x${bytes.length.toString(16)})`,
        };
      }
      if (!reachableExternalTargets.has(eo)) {
        return {
          ok: false,
          code: "prove-invalid-exit-offset",
          message: `fragment exit offset ${String(eo)} is not a reachable external target of this slice`,
        };
      }
      fragmentExitSet.add(eo);
    }
  }

  const bindings = buildBindings(spec, hints);
  if (!bindings.ok) return bindings;
  const { paramBindings, retBindings, retExprs } = bindings;
  const specHasFloat =
    (spec.fpEnv !== undefined && spec.fpEnv !== null) ||
    spec.params.some((p) => p.kind === "float") ||
    spec.returns.some((r) => r.sort === "f32" || r.sort === "f64" || r.sort === "vec4f" || r.sort === "vec2d" || r.sort === "v128") ||
    spec.folds.some((f) => f.elem === "f32le" || f.elem === "f64le");
  const allowArm64Fp = fpModel === "ieee" || specHasFloat;
  const calleeUsesNeon =
    hints !== null &&
    hints.calleeSummaries !== undefined &&
    hints.calleeSummaries.some(
      (cs) =>
        cs.clobbers.some((cl) => /^v\d+$/.test(cl)) ||
        (cs.hoare !== undefined &&
          (cs.hoare.spec.params.some((p) => p.kind === "float") ||
            cs.hoare.spec.returns.some((r) => r.sort === "f32" || r.sort === "f64" || r.sort === "vec4f"))),
    );
  const useNeon = routineUsesNeon(decoded.insns) || allowArm64Fp || hintsUseVec(hints) || calleeUsesNeon;
  const termBudgetLimit = useNeon ? MAX_TERM_CHARS_VEC : MAX_TERM_CHARS;
  const execTermBudgetLimit = useNeon ? MAX_TERM_CHARS_VEC : MAX_EXEC_TERM_CHARS;
  const nextSym = { n: 0 };
  const termBudget = { remaining: termBudgetLimit };
  const execTermBudget = { remaining: execTermBudgetLimit };
  const activeFpRm: FpRoundingMode = spec.fpEnv !== undefined && spec.fpEnv !== null ? spec.fpEnv.rounding_mode : "RNE";
  const entry = freshState("s0", 0, useNeon, nextSym, execTermBudget);
  entry.st.allowFp = allowArm64Fp;
  entry.st.fpRoundingMode = activeFpRm;
  const foldFnNames = new Map<string, string>();
  const baseHeader: string[] = [
    "(set-option :produce-models false)",
    ...entry.decls,
  ];
  const preAsserts: string[] = [];

  // AAPCS64 entry invariant: SP is 16-byte aligned
  preAsserts.push("(= ((_ extract 3 0) s0_sp) #x0)");

  // Contract bounds + pointer non-wrap + span arithmetic non-overflow
  const ptrSpanTerms = new Map<string, { base: string; span: string }>();
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const pTerm = readParamTerm(entry.st, spec, paramBindings, p.name);
    if (pTerm === null) return { ok: false, code: "prove-binding-error", message: `no register binding for '${p.name}'` };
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
      if (!p.nullable) preAsserts.push("(not (= " + pTerm + " " + bvZero(64) + "))");
      let spanTerm: string | null = null;
      if (p.spanExpr !== null) {
        const spRes = lowerSpanExprU64(p.spanExpr, entry.st, spec, paramBindings, termBudget);
        if (spRes === null) {
          return termBudget.remaining < 0
            ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering span for '${p.name}'` }
            : { ok: false, code: "prove-binding-error", message: `cannot lower span_bytes for pointer '${p.name}'` };
        }
        for (let k = 0; k < spRes.noOverflow.length; k++) preAsserts.push(spRes.noOverflow[k] as string);
        spanTerm = spRes.term;
      } else if (p.spanParam !== null) {
        spanTerm = readParamAsU64(entry.st, spec, paramBindings, p.spanParam);
      } else if (p.fixedSpan !== null) {
        spanTerm = bv64Int(p.fixedSpan);
      }
      if (spanTerm !== null) {
        preAsserts.push("(bvuge (bvadd " + pTerm + " " + spanTerm + ") " + pTerm + ")");
        ptrSpanTerms.set(p.name, { base: pTerm, span: spanTerm });
      }
    }
  }

  // Disjointness of declared `memory.disjoint_pairs`
  for (let i = 0; i < spec.disjointPairs.length; i++) {
    const pair = spec.disjointPairs[i] as [string, string];
    const a = ptrSpanTerms.get(pair[0]);
    const b = ptrSpanTerms.get(pair[1]);
    if (a !== undefined && b !== undefined) {
      preAsserts.push(disjointPairAssertion(a.base, a.span, b.base, b.span));
    }
  }

  // Stack window disjointness from all parameter pointer spans. A zero-length pointer span
  // touches no bytes and may sit at any address, including inside the private stack window.
  const privBytes = spec.stackBytes + spec.redZoneBytes;
  const extStackReadRegions: { lo: string; hi: string; nonEmpty: string }[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const binding = paramBindings.get(p.name);
    if (binding === undefined) continue;
    const extLoc = parseExtendedParamLoc(binding.reg);
    if (isStackParamLoc(extLoc)) {
      const sw = extendedStackLocWidth(extLoc) as 1 | 4 | 8;
      const addr = extLoc.disp === 0 ? "s0_sp" : "(bvadd s0_sp " + bv64Int(extLoc.disp) + ")";
      const addrHi = "(bvadd s0_sp " + bv64Int(extLoc.disp + sw) + ")";
      extStackReadRegions.push({ lo: addr, hi: addrHi, nonEmpty: "true" });
    }
  }
  const callerWindowTop =
    callerStackWindow !== null && callerStackWindow.windowBytes > 0
      ? callerStackWindow.forbiddenPrefixBytes + callerStackWindow.windowBytes
      : 0;
  const forbiddenPrefix =
    callerStackWindow !== null && callerStackWindow.forbiddenPrefixBytes > 0
      ? callerStackWindow.forbiddenPrefixBytes
      : 0;
  if (privBytes > 0 || callerWindowTop > 0 || extStackReadRegions.length > 0) {
    preAsserts.push("(bvuge s0_sp " + bv64Int(privBytes + 16) + ")");
    preAsserts.push("(bvule s0_sp #xffffffffffff0000)");
  }
  // Pointer parameters (both read-only and writable) are ONLY excluded from the callee's private
  // stack frame `[s0_sp - privBytes, s0_sp)` and any ABI return-address / forbidden prefix
  // `[s0_sp, s0_sp + forbiddenPrefix)` — never from any caller stack-argument or foreign ABI
  // caller window (`extStackReadRegions` or `--caller-stack-bytes`), which live in `s0_mem` so
  // aliasing stores and loads are faithfully modeled.
  if (privBytes > 0 || forbiddenPrefix > 0) {
    const privLo = privBytes > 0 ? "(bvsub s0_sp " + bv64Int(privBytes) + ")" : "s0_sp";
    const stackTop = forbiddenPrefix > 0 ? "(bvadd s0_sp " + bv64Int(forbiddenPrefix) + ")" : "s0_sp";
    for (const [, info] of ptrSpanTerms) {
      preAsserts.push(
        "(or (= " + info.span + " " + bv64Int(0) + ") (bvule (bvadd " + info.base + " " + info.span + ") " + privLo + ") (bvuge " + info.base + " " + stackTop + "))",
      );
    }
  }

  // Allowed memory regions for `--smt-only` bounds checking.
  type MemRegion = { lo: string; hi: string; nonEmpty: string };
  const readRegions: MemRegion[] = [...extStackReadRegions];
  const writeRegions: MemRegion[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind !== "ptr") continue;
    const info = ptrSpanTerms.get(p.name);
    if (info === undefined) continue;
    const pAlign = p.align !== undefined && p.align > 1 ? p.align : 1;
    if (pAlign > 1) {
      const alignPred = "(= (bvand " + info.base + " " + bv64Int(pAlign - 1) + ") " + bv64Int(0) + ")";
      preAsserts.push(p.nullable ? "(or (= " + info.base + " " + bv64Int(0) + ") " + alignPred + ")" : alignPred);
    }
    const reg: MemRegion = {
      lo: info.base,
      hi: "(bvadd " + info.base + " " + info.span + ")",
      nonEmpty: "(not (= " + info.span + " " + bv64Int(0) + "))",
    };
    if (p.access === "read" || p.access === "readwrite") readRegions.push(reg);
    if (p.access === "write" || p.access === "readwrite") writeRegions.push(reg);
  }
  if (privBytes > 0) {
    const stackReg: MemRegion = {
      lo: "(bvsub s0_sp " + bv64Int(privBytes) + ")",
      hi: "s0_sp",
      nonEmpty: "true",
    };
    readRegions.push(stackReg);
    writeRegions.push(stackReg);
  }
  if (callerStackWindow !== null && callerStackWindow.windowBytes > 0) {
    const cLo =
      callerStackWindow.forbiddenPrefixBytes === 0
        ? "s0_sp"
        : "(bvadd s0_sp " + bv64Int(callerStackWindow.forbiddenPrefixBytes) + ")";
    const cHi = "(bvadd s0_sp " + bv64Int(callerStackWindow.forbiddenPrefixBytes + callerStackWindow.windowBytes) + ")";
    const callerReg: MemRegion = { lo: cLo, hi: cHi, nonEmpty: "true" };
    readRegions.push(callerReg);
    if (callerStackWindow.writable) {
      writeRegions.push(callerReg);
    }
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
  const roTableLemmas: Arm64RoTableLemmaSpec[] = [];
  const emittedByteFnNames = new Set<string>();
  const flushUsedByteFns = (): void => {
    for (let i = 0; i < roTableLemmas.length; i++) {
      const sp = roTableLemmas[i] as Arm64RoTableLemmaSpec;
      if (sp.byteFnUsed.used && !emittedByteFnNames.has(sp.byteFnName)) {
        emittedByteFnNames.add(sp.byteFnName);
        baseHeader.push(sp.byteFnDef);
      }
    }
  };
  for (let rt = 0; rt < roTables.length; rt++) {
    const tbl = roTables[rt]!;
    if (tbl.bytes.length === 0) continue;
    const tLo = arm64RelocVaExpr(tbl.va, jtIsPie);
    const tHi = arm64RelocVaExpr(tbl.va + tbl.bytes.length, jtIsPie);
    readRegions.push({ lo: tLo, hi: tHi, nonEmpty: "true" });
    if (tbl.bytes.length <= RO_TABLE_BYTE_PIN_THRESHOLD) {
      for (let b = 0; b < tbl.bytes.length; b++) {
        const byteVa = tbl.va + b;
        if (emittedRoByteVas.has(byteVa)) continue;
        emittedRoByteVas.add(byteVa);
        preAsserts.push("(= (select s0_mem " + arm64RelocVaExpr(byteVa, jtIsPie) + ") " + bv8Hex(tbl.bytes[b] as number) + ")");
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
        byteLits.push(bv8Hex(tbl.bytes[b] as number));
        const byteVa = tbl.va + b;
        if (!emittedRoByteVas.has(byteVa)) {
          emittedRoByteVas.add(byteVa);
          roNonVacuityAsserts.push("(= (select s0_mem " + arm64RelocVaExpr(byteVa, jtIsPie) + ") " + bv8Hex(tbl.bytes[b] as number) + ")");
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
      const wReg = writeRegions[wr] as MemRegion;
      preAsserts.push("(or (not " + wReg.nonEmpty + ") (bvule " + wReg.hi + " " + tLo + ") (bvuge " + wReg.lo + " " + tHi + "))");
    }
  }

  // Guarded fold axioms (`n < count`, `count < 2^64 - 1`)
  const nextQuantId = { n: 0 };
  const ctxBase: LowerCtx = {
    spec,
    entryState: entry.st,
    curState: entry.st,
    callerStackWindow,
    paramBindings,
    retBindings,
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
    const ptrTerm = readParamTerm(entry.st, spec, paramBindings, f.ptr);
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
    const ptr2Term = ptr2Name !== null ? readParamTerm(entry.st, spec, paramBindings, ptr2Name) : null;
    if (ptr2Name !== null && ptr2Term === null) {
      return { ok: false, code: "prove-binding-error", message: `fold '${f.name}' missing secondary pointer '${ptr2Name}' binding` };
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
    const baseAssert = "(= (" + fnName + " " + bvZero(64) + ") " + initLowered.term + ")";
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
    foldInfos.push({ fnName, cntTerm, stepIdx, baseAssert, stepBody });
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

  // Share `lets` as declared constants (`let_I`)
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i] as (typeof spec.lets)[number];
    const lowered = lowerExprChecked(l.expr, ctxBase);
    if (lowered === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering let '${l.name}'` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower let '${l.name}'` };
    }
    if (lowered.safe !== "true") {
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
  function pushVc(name: string, kind: SmtVcKind, lines: string[], qfParts?: string[][], refuteLines?: string[], exactConjunctSplit?: boolean): { ok: true } | { ok: false; code: string; message: string } {
    const vc = makeVc(name, kind, lines, qfParts, refuteLines, exactConjunctSplit);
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

  // VC 0: Non-vacuity check (MUST be `sat`; includes certified bytes of large jump tables
  // so preconditions contradicting them fail closed rather than proving vacuously)
  const nvLines: string[] = [...baseHeader];
  for (let i = 0; i < preAsserts.length; i++) nvLines.push("(assert " + (preAsserts[i] as string) + ")");
  for (let i = 0; i < roNonVacuityAsserts.length; i++) nvLines.push("(assert " + (roNonVacuityAsserts[i] as string) + ")");
  for (let i = 0; i < foldNonVacuityAxioms.length; i++) nvLines.push("(assert " + (foldNonVacuityAxioms[i] as string) + ")");
  nvLines.push("(check-sat)");
  const nvPush = pushVc("vc_non_vacuity", "non_vacuity", nvLines);
  if (!nvPush.ok) return nvPush;

  // Div/rem-by-zero and fold-bound safety VCs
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

  function lowerPost(curState: Arm64SymState, strideOverride: number | null = null): string | null {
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
      curState.path.push("(= (" + fnName + " " + bvZero(64) + ") " + initLowered.term + ")");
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
    const postStride =
      strideOverride !== null
        ? strideOverride
        : hints !== null && hints.forallStride !== undefined && hints.forallStride !== null
          ? hints.forallStride
          : null;
    if (!eraseOnly) {
      for (let i = 0; i < spec.ensures.length; i++) {
        const rawEnsure = spec.ensures[i] as SpecExpr;
        const ensure = postStride === null ? rawEnsure : unrollForallGoals(rawEnsure, postStride);
        const c = lowerExprChecked(ensure, ctx);
        if (c === null) return null;
        if (c.safe !== "true") clauses.push(c.safe);
        clauses.push(c.term);
      }
    }
    if (spec.secrets !== undefined && spec.secrets !== null && spec.secrets.erase.memory.length > 0) {
      for (let i = 0; i < spec.secrets.erase.memory.length; i++) {
        const em = spec.secrets.erase.memory[i] as (typeof spec.secrets.erase.memory)[number];
        const varName = "erase_i_" + String(i);
        const loExpr = arm64ByteSpanRefToU64Expr(em.offBytes, spec.params);
        const lenExpr = arm64ByteSpanRefToU64Expr(em.lenBytes, spec.params);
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
    if (clauses.length === 0) return "true";
    return clauses.length === 1 ? (clauses[0] as string) : "(and " + clauses.join(" ") + ")";
  }

  function memAccessInBoundsExpr(acc: RecordedArm64MemAccess): string {
    const regions = acc.write ? writeRegions : readRegions;
    if (regions.length === 0) return "false";
    const widthTerm = acc.widthExpr !== undefined ? acc.widthExpr : bv64Int(acc.width);
    const endAddr = "(bvadd " + acc.addr + " " + widthTerm + ")";
    const noWrap = "(bvuge " + endAddr + " " + acc.addr + ")";
    const parts: string[] = [];
    for (let i = 0; i < regions.length; i++) {
      const reg = regions[i] as MemRegion;
      parts.push("(and " + reg.nonEmpty + " (bvuge " + acc.addr + " " + reg.lo + ") (bvule " + endAddr + " " + reg.hi + "))");
    }
    const inAny = parts.length === 1 ? (parts[0] as string) : "(or " + parts.join(" ") + ")";
    const emptyOk = acc.widthExpr !== undefined ? "(= " + widthTerm + " " + bv64Int(0) + ")" : null;
    const baseBound = emptyOk !== null ? "(or " + emptyOk + " (and " + noWrap + " " + inAny + "))" : "(and " + noWrap + " " + inAny + ")";
    if (acc.requiredAlign > 1) {
      const aligned = "(= (bvand " + acc.addr + " " + bv64Int(acc.requiredAlign - 1) + ") " + bv64Int(0) + ")";
      return "(and " + aligned + " " + baseBound + ")";
    }
    return baseBound;
  }

  const calleeByTarget = new Map<number, CalleeSummaryHint>();
  if (hints !== null && hints.calleeSummaries !== undefined) {
    for (let i = 0; i < hints.calleeSummaries.length; i++) {
      const cs = hints.calleeSummaries[i] as CalleeSummaryHint;
      calleeByTarget.set(cs.target, cs);
    }
  }
  const hasCallees = calleeByTarget.size > 0;

  function emitPreCallVcs(
    tagPrefix: string,
    extraDecls: readonly string[],
    extraAsserts: readonly string[],
    obligations: readonly Arm64PreCallObligation[],
  ): { ok: true } | { ok: false; code: string; message: string } {
    for (let i = 0; i < obligations.length; i++) {
      const ob = obligations[i] as Arm64PreCallObligation;
      const goal = ob.goals.length === 1 ? (ob.goals[0] as string) : "(and " + ob.goals.join(" ") + ")";
      const lines: string[] = [...baseHeader, ...extraDecls, ...ob.decls];
      for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
      for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
      for (let k = 0; k < extraAsserts.length; k++) lines.push("(assert " + (extraAsserts[k] as string) + ")");
      for (let k = 0; k < ob.defs.length; k++) lines.push("(assert " + (ob.defs[k] as string) + ")");
      for (let k = 0; k < ob.path.length; k++) lines.push("(assert " + (ob.path[k] as string) + ")");
      lines.push("(assert (not " + goal + "))");
      lines.push("(check-sat)");
      const pushed = pushVc("vc_precall_" + tagPrefix + "_" + String(i), "proof", lines);
      if (!pushed.ok) return pushed;
    }
    return { ok: true };
  }

  function emitMemBoundsVcsForExits(
    tagPrefix: string,
    extraDecls: readonly string[],
    extraAsserts: readonly string[],
    exits: readonly Arm64SymState[],
  ): { ok: true } | { ok: false; code: string; message: string } {
    // Always emit mandatory jump-table target exhaustiveness VCs (both standard and `--smt-only`)
    // so any missing or off-by-one bounds guard is refuted rather than silently dropped.
    const seenJt = new Set<string>();
    for (let i = 0; i < exits.length; i++) {
      const ex = exits[i] as Arm64SymState;
      for (let j = 0; j < ex.jumpTableChecks.length; j++) {
        const jc = ex.jumpTableChecks[j] as RecordedArm64JumpTableCheck;
        const key = String(jc.jmpOffset) + "\0" + jc.targetBv + "\0" + jc.pathSnapshot.join("\0");
        if (seenJt.has(key)) continue;
        seenJt.add(key);
        const eqs: string[] = [];
        for (let k = 0; k < jc.allowedTargetVas.length; k++) {
          eqs.push("(= " + jc.targetBv + " " + (jc.allowedTargetVas[k] as string) + ")");
        }
        const goal = eqs.length === 1 ? (eqs[0] as string) : "(or " + eqs.join(" ") + ")";
        const lines: string[] = [...baseHeader, ...extraDecls];
        for (let d = 0; d < jc.declCount; d++) lines.push(ex.decls[d] as string);
        for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
        for (let k = 0; k < extraAsserts.length; k++) lines.push("(assert " + (extraAsserts[k] as string) + ")");
        for (let d = 0; d < jc.defCount; d++) lines.push("(assert " + (ex.defs[d] as string) + ")");
        for (let d = 0; d < jc.roLemmaCount; d++) lines.push("(assert " + (ex.rodataLemmas[d] as string) + ")");
        for (let k = 0; k < jc.pathSnapshot.length; k++) lines.push("(assert " + (jc.pathSnapshot[k] as string) + ")");
        lines.push("(assert (not " + goal + "))");
        lines.push("(check-sat)");
        const pushed = pushVc("vc_jt_exhaust_" + tagPrefix + "_" + String(i) + "_" + String(j), "proof", lines);
        if (!pushed.ok) return pushed;
      }
    }
    if (!smtOnly && !hasCallees) return { ok: true };
    for (let i = 0; i < exits.length; i++) {
      const ex = exits[i] as Arm64SymState;
      if (smtOnly) {
        for (let m = 0; m < ex.memAccesses.length; m++) {
          const acc = ex.memAccesses[m] as RecordedArm64MemAccess;
          const goal = memAccessInBoundsExpr(acc);
          const lines: string[] = [...baseHeader, ...extraDecls];
          for (let d = 0; d < acc.declCount; d++) lines.push(ex.decls[d] as string);
          for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
          for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
          for (let k = 0; k < extraAsserts.length; k++) lines.push("(assert " + (extraAsserts[k] as string) + ")");
          for (let d = 0; d < acc.defCount; d++) lines.push("(assert " + (ex.defs[d] as string) + ")");
          for (let k = 0; k < acc.pathSnapshot.length; k++) lines.push("(assert " + (acc.pathSnapshot[k] as string) + ")");
          lines.push("(assert (not " + goal + "))");
          lines.push("(check-sat)");
          const pushed = pushVc("vc_mem_" + tagPrefix + "_" + String(i) + "_" + String(m), "proof", lines);
          if (!pushed.ok) return pushed;
        }
        for (let a = 0; a < ex.spAlignChecks.length; a++) {
          const sc = ex.spAlignChecks[a] as RecordedArm64SpAlign;
          const goal = "(= ((_ extract 3 0) " + sc.sp + ") #x0)";
          const lines: string[] = [...baseHeader, ...extraDecls];
          for (let d = 0; d < sc.declCount; d++) lines.push(ex.decls[d] as string);
          for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
          for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
          for (let k = 0; k < extraAsserts.length; k++) lines.push("(assert " + (extraAsserts[k] as string) + ")");
          for (let d = 0; d < sc.defCount; d++) lines.push("(assert " + (ex.defs[d] as string) + ")");
          for (let k = 0; k < sc.pathSnapshot.length; k++) lines.push("(assert " + (sc.pathSnapshot[k] as string) + ")");
          lines.push("(assert (not " + goal + "))");
          lines.push("(check-sat)");
          const pushed = pushVc("vc_sp_align_" + tagPrefix + "_" + String(i) + "_" + String(a), "proof", lines);
          if (!pushed.ok) return pushed;
        }
      }
      for (let r = 0; r < ex.retChecks.length; r++) {
        const rc = ex.retChecks[r] as RecordedArm64RetCheck;
        const goal = "(and (= " + rc.x30 + " s0_x30) (= " + rc.sp + " s0_sp))";
        const lines: string[] = [...baseHeader, ...extraDecls];
        for (let d = 0; d < rc.declCount; d++) lines.push(ex.decls[d] as string);
        for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
        for (let k = 0; k < extraAsserts.length; k++) lines.push("(assert " + (extraAsserts[k] as string) + ")");
        for (let d = 0; d < rc.defCount; d++) lines.push("(assert " + (ex.defs[d] as string) + ")");
        for (let k = 0; k < rc.pathSnapshot.length; k++) lines.push("(assert " + (rc.pathSnapshot[k] as string) + ")");
        lines.push("(assert (not " + goal + "))");
        lines.push("(check-sat)");
        const pushed = pushVc("vc_ret_integrity_" + tagPrefix + "_" + String(i) + "_" + String(r), "proof", lines);
        if (!pushed.ok) return pushed;
      }
    }
    return { ok: true };
  }

  // Run entry paths first so auto_frame can inspect entry-to-cutpoint register values.
  const entryPreCalls: Arm64PreCallObligation[] = [];
  const entryCalleeCtx: Arm64CalleeExecCtx | null = hasCallees
    ? { byTarget: calleeByTarget, baseCtx: ctxBase, preCallSink: entryPreCalls, insnMap }
    : null;
  if (smtJtCtx !== null) entry.st.isPie = smtJtCtx.isPie;
  if (roTableLemmas.length > 0) entry.st.roTableLemmas = roTableLemmas;
  const entryRun = runAcyclic(insnMap, bytes, entry.st, stopOffsets, fragmentExitSet, entryCalleeCtx, smtJtCtx);
  if (!entryRun.ok) return entryRun;
  flushUsedByteFns();
  const entryPreCallRes = emitPreCallVcs("entry", [], [], entryPreCalls);
  if (!entryPreCallRes.ok) return entryPreCallRes;

  // Pre-run all cutpoints so auto_frame can inspect exact symbolic register preservation across loops.
  type RawCutRun = {
    inv: HintInvariant;
    lp: { st: Arm64SymState; decls: string[] };
    exits: Arm64SymState[];
    preCalls: Arm64PreCallObligation[];
    mergedBranchWitnesses: Arm64MergedBranchWitness[];
  };
  const rawCutRuns: RawCutRun[] = [];
  const cutNodes: number[] = [];
  const adj = new Map<number, Set<number>>();
  if (hints !== null && hints.invariants.length > 0) {
    for (let h = 0; h < hints.invariants.length; h++) {
      const inv = hints.invariants[h] as HintInvariant;
      const lpExecBudget = { remaining: execTermBudgetLimit };
      const lp = freshState("sl_" + inv.offset.toString(16), inv.offset, useNeon, nextSym, lpExecBudget);
      lp.st.allowFp = allowArm64Fp;
      lp.st.fpRoundingMode = activeFpRm;
      if (smtJtCtx !== null) lp.st.isPie = smtJtCtx.isPie;
      if (roTableLemmas.length > 0) lp.st.roTableLemmas = roTableLemmas;
      const lpPreCalls: Arm64PreCallObligation[] = [];
      const lpCalleeCtx: Arm64CalleeExecCtx | null = hasCallees
        ? { byTarget: calleeByTarget, baseCtx: ctxBase, preCallSink: lpPreCalls, insnMap }
        : null;
      const lpRun = runAcyclic(insnMap, bytes, lp.st, stopOffsets, fragmentExitSet, lpCalleeCtx, smtJtCtx);
      if (!lpRun.ok) return lpRun;
      flushUsedByteFns();
      const targets = new Set<number>();
      for (let i = 0; i < lpRun.exits.length; i++) {
        const ex = lpRun.exits[i] as Arm64SymState;
        if (ex.loc.kind === "at") targets.add(ex.loc.offset);
      }
      cutNodes.push(inv.offset);
      adj.set(inv.offset, targets);
      rawCutRuns.push({ inv, lp, exits: lpRun.exits, preCalls: lpPreCalls, mergedBranchWitnesses: lpRun.mergedBranchWitnesses });
    }
  }

  // Sound opt-in loop auto-framing: frame GPRs/NEON registers unchanged across the loop,
  // either equal to their entry `s0_<reg>` or to a single prologue-invariant closed `s0_*` term.
  type CutAutoFrame = { gprs: Map<string, string>; vecs: Map<string, string>; frameMem: boolean };
  const autoFrameByCut = new Map<number, CutAutoFrame>();
  if (hints !== null && hints.autoFrame && rawCutRuns.length > 0) {
    function buildDefMap(defs: readonly string[]): Map<string, string> {
      const m = new Map<string, string>();
      for (let i = 0; i < defs.length; i++) {
        const d = defs[i] as string;
        if (!d.startsWith("(= ") || !d.endsWith(")")) continue;
        const rest = d.slice(3, -1);
        const spIdx = rest.indexOf(" ");
        if (spIdx <= 0) continue;
        m.set(rest.slice(0, spIdx), rest.slice(spIdx + 1));
      }
      return m;
    }

    function expandToEntryTerm(sym: string, defMap: Map<string, string>, maxLen: number): string | null {
      const memo = new Map<string, string>();
      const visiting = new Set<string>();
      function expand(term: string, depth: number): string | null {
        if (depth > 32 || term.length > maxLen) return null;
        let out = "";
        let i = 0;
        while (i < term.length) {
          const ch = term.charCodeAt(i);
          const isIdentStart =
            (ch >= 0x41 && ch <= 0x5a) || (ch >= 0x61 && ch <= 0x7a) || ch === 0x5f;
          if (!isIdentStart) {
            out += term[i] as string;
            i += 1;
            continue;
          }
          let j = i + 1;
          while (j < term.length) {
            const c2 = term.charCodeAt(j);
            const isIdentCont =
              (c2 >= 0x41 && c2 <= 0x5a) ||
              (c2 >= 0x61 && c2 <= 0x7a) ||
              (c2 >= 0x30 && c2 <= 0x39) ||
              c2 === 0x5f;
            if (!isIdentCont) break;
            j += 1;
          }
          const tok = term.slice(i, j);
          const rhs = defMap.get(tok);
          if (rhs !== undefined) {
            const cached = memo.get(tok);
            if (cached !== undefined) {
              out += cached;
            } else {
              if (visiting.has(tok)) return null;
              visiting.add(tok);
              const exp = expand(rhs, depth + 1);
              visiting.delete(tok);
              if (exp === null) return null;
              memo.set(tok, exp);
              out += exp;
            }
          } else {
            if (tok.startsWith("v_") || tok.startsWith("m_") || tok.startsWith("sl_")) return null;
            out += tok;
          }
          if (out.length > maxLen) return null;
          i = j;
        }
        return out;
      }
      return expand(sym, 0);
    }

    const revAdj = new Map<number, Set<number>>();
    for (let h = 0; h < rawCutRuns.length; h++) {
      const src = (rawCutRuns[h] as RawCutRun).inv.offset;
      const dsts = adj.get(src);
      if (dsts === undefined) continue;
      for (const dst of dsts) {
        let s = revAdj.get(dst);
        if (s === undefined) {
          s = new Set<number>();
          revAdj.set(dst, s);
        }
        s.add(src);
      }
    }

    const rawByOffset = new Map<number, RawCutRun>();
    for (let h = 0; h < rawCutRuns.length; h++) {
      const rc = rawCutRuns[h] as RawCutRun;
      rawByOffset.set(rc.inv.offset, rc);
    }

    const entryDefMaps = entryRun.exits.map((ex) => buildDefMap(ex.defs));

    for (let h = 0; h < rawCutRuns.length; h++) {
      const cutOff = (rawCutRuns[h] as RawCutRun).inv.offset;
      // Cutpoints that can reach `cutOff` (including `cutOff` if it can reach itself).
      const ancestors = new Set<number>();
      const queue: number[] = [];
      const preds0 = revAdj.get(cutOff);
      if (preds0 !== undefined) {
        for (const p of preds0) {
          if (!ancestors.has(p)) {
            ancestors.add(p);
            queue.push(p);
          }
        }
      }
      while (queue.length > 0) {
        const cur = queue.pop() as number;
        const ps = revAdj.get(cur);
        if (ps === undefined) continue;
        for (const p of ps) {
          if (!ancestors.has(p)) {
            ancestors.add(p);
            queue.push(p);
          }
        }
      }
      const relevant = new Set<number>(ancestors);
      relevant.add(cutOff);

      // Collect all entry exits landing on `relevant`.
      const relevantEntryIdxs: number[] = [];
      for (let ei = 0; ei < entryRun.exits.length; ei++) {
        const ex = entryRun.exits[ei] as Arm64SymState;
        if (ex.loc.kind === "at" && relevant.has(ex.loc.offset)) relevantEntryIdxs.push(ei);
      }
      if (relevantEntryIdxs.length === 0) continue;

      const gprs = new Map<string, string>();
      for (let ri = 0; ri < ARM64_REG64.length; ri++) {
        const r = ARM64_REG64[ri] as string;
        if (ARM64_FORBIDDEN_REGS.indexOf(r) >= 0) continue;
        let preservedInLoops = true;
        for (const anc of ancestors) {
          const rc = rawByOffset.get(anc);
          if (rc === undefined) continue;
          const startSym = rc.lp.st.regs.get(r);
          for (let ei = 0; ei < rc.exits.length; ei++) {
            const ex = rc.exits[ei] as Arm64SymState;
            if (ex.loc.kind === "at" && relevant.has(ex.loc.offset)) {
              if (ex.regs.get(r) !== startSym) {
                preservedInLoops = false;
                break;
              }
            }
          }
          if (!preservedInLoops) break;
        }
        if (!preservedInLoops) continue;

        let commonTerm: string | null = null;
        let ok = true;
        for (let k = 0; k < relevantEntryIdxs.length; k++) {
          const ei = relevantEntryIdxs[k] as number;
          const ex = entryRun.exits[ei] as Arm64SymState;
          const sym = ex.regs.get(r);
          if (sym === undefined) {
            ok = false;
            break;
          }
          const expanded =
            sym === entry.st.regs.get(r)
              ? sym
              : expandToEntryTerm(sym, entryDefMaps[ei] as Map<string, string>, 2048);
          if (expanded === null) {
            ok = false;
            break;
          }
          if (commonTerm === null) commonTerm = expanded;
          else if (commonTerm !== expanded) {
            ok = false;
            break;
          }
        }
        if (ok && commonTerm !== null) gprs.set(r, commonTerm);
      }

      const vecs = new Map<string, string>();
      if (useNeon && entry.st.vecs !== null) {
        for (let vi = 0; vi < ARM64_REG_V.length; vi++) {
          const vn = ARM64_REG_V[vi] as string;
          let preservedInLoops = true;
          for (const anc of ancestors) {
            const rc = rawByOffset.get(anc);
            if (rc === undefined || rc.lp.st.vecs === null) continue;
            const startSym = rc.lp.st.vecs.get(vn);
            for (let ei = 0; ei < rc.exits.length; ei++) {
              const ex = rc.exits[ei] as Arm64SymState;
              if (ex.loc.kind === "at" && relevant.has(ex.loc.offset)) {
                if (ex.vecs === null || ex.vecs.get(vn) !== startSym) {
                  preservedInLoops = false;
                  break;
                }
              }
            }
            if (!preservedInLoops) break;
          }
          if (!preservedInLoops) continue;

          let commonTerm: string | null = null;
          let ok = true;
          for (let k = 0; k < relevantEntryIdxs.length; k++) {
            const ei = relevantEntryIdxs[k] as number;
            const ex = entryRun.exits[ei] as Arm64SymState;
            const sym = ex.vecs !== null ? ex.vecs.get(vn) : undefined;
            if (sym === undefined) {
              ok = false;
              break;
            }
            const expanded =
              sym === entry.st.vecs.get(vn)
                ? sym
                : expandToEntryTerm(sym, entryDefMaps[ei] as Map<string, string>, 2048);
            if (expanded === null) {
              ok = false;
              break;
            }
            if (commonTerm === null) commonTerm = expanded;
            else if (commonTerm !== expanded) {
              ok = false;
              break;
            }
          }
          if (ok && commonTerm !== null) vecs.set(vn, commonTerm);
        }
      }

      let frameMem = true;
      for (let k = 0; k < relevantEntryIdxs.length; k++) {
        const ei = relevantEntryIdxs[k] as number;
        if ((entryRun.exits[ei] as Arm64SymState).mem !== entry.st.mem) {
          frameMem = false;
          break;
        }
      }
      if (frameMem) {
        for (const rel of relevant) {
          const rc = rawByOffset.get(rel);
          if (rc === undefined) continue;
          for (let ei = 0; ei < rc.exits.length; ei++) {
            const ex = rc.exits[ei] as Arm64SymState;
            if (ex.loc.kind === "at" && relevant.has(ex.loc.offset) && ex.mem !== rc.lp.st.mem) {
              frameMem = false;
              break;
            }
          }
          if (!frameMem) break;
        }
      }

      autoFrameByCut.set(cutOff, { gprs, vecs, frameMem });
    }
  }

  function lowerInv(
    inv: HintInvariant,
    curState: Arm64SymState,
    unrollGoals: boolean = false,
    strideOverride: number | null = null,
  ): LoweredExpr | null {
    const af = autoFrameByCut.get(inv.offset);
    const ctx: LowerCtx = {
      ...ctxBase,
      curState,
      vars: new Map<string, string>(),
      exactMemUnchanged: af !== undefined && af.frameMem,
    };
    const invStride =
      strideOverride !== null
        ? strideOverride
        : inv.unroll !== undefined && inv.unroll !== null
          ? inv.unroll
          : hints !== null && hints.forallStride !== undefined && hints.forallStride !== null
            ? hints.forallStride
            : null;
    const exprToLower = unrollGoals && invStride !== null ? unrollForallGoals(inv.expr, invStride) : inv.expr;
    const lowered = lowerExprChecked(exprToLower, ctx);
    if (lowered === null) return null;
    if (af === undefined || (af.gprs.size === 0 && af.vecs.size === 0 && !af.frameMem)) return lowered;
    const parts: string[] = [lowered.term];
    if (af.frameMem && curState.mem !== entry.st.mem) {
      parts.push("(= " + curState.mem + " " + entry.st.mem + ")");
    }
    for (const [r, entryTerm] of af.gprs) {
      const curSym = curState.regs.get(r);
      if (curSym !== undefined) parts.push("(= " + curSym + " " + entryTerm + ")");
    }
    if (curState.vecs !== null) {
      for (const [vn, entryTerm] of af.vecs) {
        const curSym = curState.vecs.get(vn);
        if (curSym !== undefined) parts.push("(= " + curSym + " " + entryTerm + ")");
      }
    }
    return {
      term: parts.length === 1 ? (parts[0] as string) : "(and " + parts.join(" ") + ")",
      safe: lowered.safe,
    };
  }

  function lowerRank(inv: HintInvariant, curState: Arm64SymState): LoweredExpr | null {
    if (inv.ranking === null) return null;
    const ctx: LowerCtx = { ...ctxBase, curState, vars: new Map<string, string>() };
    return lowerExprChecked(inv.ranking, ctx);
  }

  // Entry VCs: 0 -> {cutpoints, ret}
  const entryMemRes = emitMemBoundsVcsForExits("entry", [], [], entryRun.exits);
  if (!entryMemRes.ok) return entryMemRes;
  const unrolledFoldInfos: UnrolledFoldInfo[] = [];
  for (let i = 0; i < foldInfos.length; i++) {
    const fi = foldInfos[i] as FoldAxiomInfo;
    unrolledFoldInfos.push({
      fnName: fi.fnName,
      stepIdx: fi.stepIdx,
      baseAssert: fi.baseAssert,
      stepBody: fi.stepBody,
    });
  }

  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as Arm64SymState;
    let goal: string | null = null;
    let tag = "ret";
    if (ex.loc.kind === "returned") {
      goal = lowerPost(ex);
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
    const lines: string[] = [...baseHeader, ...ex.decls];
    for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
    for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
    for (let k = 0; k < ex.defs.length; k++) lines.push("(assert " + (ex.defs[k] as string) + ")");
    for (let k = 0; k < ex.rodataLemmas.length; k++) lines.push("(assert " + (ex.rodataLemmas[k] as string) + ")");
    for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
    lines.push("(assert (not " + goal + "))");
    lines.push("(check-sat)");
    const entryHdr = [...baseHeader, ...ex.decls];
    const qfUnrolled = buildUnrolledFoldChainParts({
      headerDecls: entryHdr,
      preAsserts,
      foldInfos: unrolledFoldInfos,
      preInv: null,
      defs: ex.defs,
      path: ex.path,
      goal,
      maxVcChars: MAX_VC_CHARS,
    });
    const qfLines = qfUnrolled === null ? buildFoldQfWeakeningLines(entryHdr, preAsserts, foldInfos, null, ex.defs, ex.path, goal) : null;
    let qfParts: string[][] | undefined = qfUnrolled !== null ? qfUnrolled : qfLines !== null ? [qfLines] : undefined;
    let exactConjunctSplit = false;
    if (qfParts === undefined && allowArm64Fp) {
      const clauses = splitSmtTopAndClauses(goal);
      if (clauses.length > 1) {
        const prefixLineCount = Math.max(0, lines.length - 2);
        const projectedLines = clauses.length * (prefixLineCount + 2);
        let prefixChars = 0;
        for (let k = 0; k < prefixLineCount; k++) prefixChars += (lines[k] as string).length + 1;
        let clausesChars = 0;
        for (let k = 0; k < clauses.length; k++) clausesChars += (clauses[k] as string).length + 28;
        const projectedChars = clauses.length * prefixChars + clausesChars;
        if (
          clauses.length > MAX_SPLIT_PARTS ||
          projectedLines > MAX_SPLIT_TOTAL_LINES ||
          projectedChars > MAX_SPLIT_TOTAL_CHARS
        ) {
          return {
            ok: false,
            code: "prove-vc-budget",
            message: `arm64 VC 'vc_entry_${String(i)}_${tag}' split query budget exceeded (${String(clauses.length)} parts, ${String(projectedLines)} lines, ${String(projectedChars)} chars)`,
          };
        }
        const prefix = lines.slice(0, prefixLineCount);
        qfParts = clauses.map((cl) => [...prefix, "(assert (not " + cl + "))", "(check-sat)"]);
        exactConjunctSplit = true;
      }
    }
    const refuteLines = buildFoldRefuteLines(lines, foldInfos);
    const pushed = pushVc("vc_entry_" + String(i) + "_" + tag, "proof", lines, qfParts, refuteLines, exactConjunctSplit);
    if (!pushed.ok) return pushed;
  }

  // Cutpoint / loop VCs with Tarjan SCC ranking enforcement
  if (rawCutRuns.length > 0) {
    type CutRun = {
      inv: HintInvariant;
      lpDecls: string[];
      preInv: string;
      preRank: LoweredExpr | null;
      exits: Arm64SymState[];
      preCalls: Arm64PreCallObligation[];
    };
    const cutRuns: CutRun[] = [];

    for (let h = 0; h < rawCutRuns.length; h++) {
      const rc = rawCutRuns[h] as RawCutRun;
      const inv = rc.inv;
      const preInvLowered = lowerInv(inv, rc.lp.st, false);
      if (preInvLowered === null) {
        return termBudget.remaining < 0
          ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on invariant 0x${inv.offset.toString(16)}` }
          : { ok: false, code: "prove-lower-error", message: `cannot lower invariant at 0x${inv.offset.toString(16)}` };
      }
      const preRank = lowerRank(inv, rc.lp.st);
      if (inv.ranking !== null && preRank === null) {
        return termBudget.remaining < 0
          ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on ranking 0x${inv.offset.toString(16)}` }
          : { ok: false, code: "prove-lower-error", message: `cannot lower ranking at 0x${inv.offset.toString(16)}` };
      }
      cutRuns.push({ inv, lpDecls: rc.lp.decls, preInv: preInvLowered.term, preRank, exits: rc.exits, preCalls: rc.preCalls });
    }

    const sccOf = computeCutpointSccs(cutNodes, adj);

    for (let h = 0; h < cutRuns.length; h++) {
      const cr = cutRuns[h] as CutRun;
      const inv = cr.inv;
      const srcScc = sccOf.get(inv.offset);
      const loopPreCallRes = emitPreCallVcs("loop_" + inv.offset.toString(16), cr.lpDecls, [cr.preInv], cr.preCalls);
      if (!loopPreCallRes.ok) return loopPreCallRes;
      const loopMemRes = emitMemBoundsVcsForExits("loop_" + inv.offset.toString(16), cr.lpDecls, [cr.preInv], cr.exits);
      if (!loopMemRes.ok) return loopMemRes;
      for (let i = 0; i < cr.exits.length; i++) {
        const ex = cr.exits[i] as Arm64SymState;
        let goal: string | null = null;
        let tag = "ret";
        const edgeStride = inv.unroll !== undefined && inv.unroll !== null ? inv.unroll : null;
        if (ex.loc.kind === "returned") {
          goal = lowerPost(ex, edgeStride);
        } else {
          const dstOff = ex.loc.offset;
          const dstInv = invByOffset.get(dstOff);
          if (dstInv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at 0x${dstOff.toString(16)}` };
          const postInvLowered = lowerInv(dstInv, ex, true, edgeStride);
          if (postInvLowered === null) {
            return termBudget.remaining < 0
              ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on invariant 0x${dstOff.toString(16)}` }
              : { ok: false, code: "prove-lower-error", message: `cannot lower invariant at 0x${dstOff.toString(16)}` };
          }
          const postInv = andSafe([postInvLowered.safe, postInvLowered.term]);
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
        const qfUnrolled = buildUnrolledFoldChainParts({
          headerDecls: loopHdr,
          preAsserts,
          foldInfos: unrolledFoldInfos,
          preInv: cr.preInv,
          defs: ex.defs,
          path: ex.path,
          goal,
          hintUnroll: inv.unroll ?? null,
          maxVcChars: MAX_VC_CHARS,
        });
        const qfLines = qfUnrolled === null ? buildFoldQfWeakeningLines(loopHdr, preAsserts, foldInfos, cr.preInv, ex.defs, ex.path, goal) : null;
        const qfParts = qfUnrolled !== null ? qfUnrolled : qfLines !== null ? [qfLines] : undefined;
        const refuteLines = buildFoldRefuteLines(lines, foldInfos);
        const pushed = pushVc("vc_loop_" + inv.offset.toString(16) + "_" + String(i) + "_" + tag, "proof", lines, qfParts, refuteLines);
        if (!pushed.ok) return pushed;
      }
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

  const buildArm64EntryWitnessQuery = (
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
  const mayReachViaCutpointOrApprox: ProofPathArm[] = [];
  for (let h = 0; h < rawCutRuns.length; h++) {
    const rc = rawCutRuns[h] as RawCutRun;
    for (let ei = 0; ei < rc.exits.length; ei++) {
      const ex = rc.exits[ei] as Arm64SymState;
      for (let ai = 0; ai < ex.takenArms.length; ai++) mayReachViaCutpointOrApprox.push(ex.takenArms[ai]!);
      for (let ai = 0; ai < ex.approxArms.length; ai++) mayReachViaCutpointOrApprox.push(ex.approxArms[ai]!);
    }
    for (let wi = 0; wi < rc.mergedBranchWitnesses.length; wi++) {
      const w = rc.mergedBranchWitnesses[wi] as Arm64MergedBranchWitness;
      for (let ai = 0; ai < w.arms.length; ai++) mayReachViaCutpointOrApprox.push(w.arms[ai]!);
    }
  }
  const entryPaths: EntryWitnessPathRecord[] = [];
  const armPrefixQueries: EntryWitnessArmQuery[] = [];
  const seenPrefixKeys = new Set<string>();
  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as Arm64SymState;
    for (let ai = 0; ai < ex.approxArms.length; ai++) {
      mayReachViaCutpointOrApprox.push(ex.approxArms[ai]!);
    }
    const snap = ex.exactSnapshot;
    const eDecls = snap !== null ? ex.decls.slice(0, snap.declCount) : ex.decls;
    const eDefs = snap !== null ? ex.defs.slice(0, snap.defCount) : ex.defs;
    const ePath = snap !== null ? ex.path.slice(0, snap.pathLen) : ex.path;
    const qRes = buildArm64EntryWitnessQuery(eDecls, eDefs, ePath, ex.rodataLemmas);
    if (!qRes.ok) return qRes;
    const smt2 = qRes.smt2;
    if (ePath.length > 0 && smt2 === null) {
      for (let ai = 0; ai < ex.takenArms.length; ai++) mayReachViaCutpointOrApprox.push(ex.takenArms[ai]!);
      continue;
    }
    entryPaths.push({
      insns: ex.visitedInsns,
      arms: ex.takenArms,
      smt2,
      truncatedByApprox: snap !== null,
    });
    for (let pi = 0; pi < ex.armPrefixes.length; pi++) {
      const ap = ex.armPrefixes[pi]!;
      const pqRes = buildArm64EntryWitnessQuery(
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
    const w = entryRun.mergedBranchWitnesses[wi] as Arm64MergedBranchWitness;
    const qRes = buildArm64EntryWitnessQuery(w.decls, w.defs, w.path, w.rodataLemmas);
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
    pathCoveragePlan,
  };
}

export type Arm64ConcreteState = {
  /** 32 pairs `[lo, hi]` for `x0..x30, sp`. */
  regsLo: readonly number[];
  regsHi: readonly number[];
  /** Optional 128 u32 words (`32 × 4`) for `v0..v31`. */
  vecs?: readonly number[];
  nzcv: number;
  /** Optional concrete memory bytes `{ addr, byte }`. */
  memBytes?: readonly { addr: number; byte: number }[];
};

/**
 * Emits a self-contained SMT-LIB2 differential-verification query checking that the SMT
 * semantics of a straight-line A64 instruction sequence (ending in `ret`) agrees bit-for-bit
 * with concrete pre/post states observed from `Arm64Cpu` + `EmuMemory`.
 *
 * The emitted query asserts `preState` + symbolic transition + `(not postMatches)`:
 * `unsat` proves exact agreement across all checked GPRs, NEON registers, NZCV flags, and memory bytes.
 */
export function emitArm64DiffCheckSmt2(
  bytes: readonly number[],
  pre: Arm64ConcreteState,
  post: Arm64ConcreteState,
  checkRegs: readonly number[],
  checkVecs: readonly number[] = [],
  checkMemAddrs: readonly number[] = [],
): { ok: true; smt2: string; feasibleSmt2: string; mismatchSmt2: string } | { ok: false; code: string; message: string } {
  const decoded = decodeArm64Leaf(bytes);
  if (!decoded.ok) return { ok: false, code: "prove-decode-failed", message: decoded.message };
  const insnMap = new Map<number, DecodedInsn>();
  for (let i = 0; i < decoded.insns.length; i++) {
    const ins = decoded.insns[i] as DecodedInsn;
    insnMap.set(ins.offset, ins);
  }
  const useNeon = routineUsesNeon(decoded.insns) || checkVecs.length > 0;
  const nextSym = { n: 0 };
  const termBudget = { remaining: MAX_TERM_CHARS };
  const entry = freshState("s0", 0, useNeon, nextSym, termBudget);
  const run = runAcyclic(insnMap, bytes, entry.st, new Set<number>());
  if (!run.ok) return run;

  const lines: string[] = ["(set-option :produce-models false)", ...entry.decls];

  // Assert exact concrete pre-state
  for (let r = 0; r < 32; r++) {
    if (r === 18) continue;
    const nm = ARM64_REG64[r] as string;
    lines.push("(assert (= s0_" + nm + " " + bv64Hex(pre.regsLo[r] as number, pre.regsHi[r] as number) + "))");
  }
  lines.push("(assert (= s0_nf " + ((pre.nzcv & 0x80000000) !== 0 ? "true" : "false") + "))");
  lines.push("(assert (= s0_zf " + ((pre.nzcv & 0x40000000) !== 0 ? "true" : "false") + "))");
  lines.push("(assert (= s0_cf " + ((pre.nzcv & 0x20000000) !== 0 ? "true" : "false") + "))");
  lines.push("(assert (= s0_vf " + ((pre.nzcv & 0x10000000) !== 0 ? "true" : "false") + "))");
  if (useNeon && pre.vecs !== undefined) {
    for (let v = 0; v < 32; v++) {
      const b = v * 4;
      lines.push(
        "(assert (= s0_" + (ARM64_REG_V[v] as string) + " " +
          bv128Hex(pre.vecs[b] as number, pre.vecs[b + 1] as number, pre.vecs[b + 2] as number, pre.vecs[b + 3] as number) + "))",
      );
    }
  }
  if (pre.memBytes !== undefined) {
    for (let i = 0; i < pre.memBytes.length; i++) {
      const mb = pre.memBytes[i] as { addr: number; byte: number };
      lines.push("(assert (= (select s0_mem " + bv64Int(mb.addr) + ") " + bv8Hex(mb.byte) + "))");
    }
  }

  // Merge all symbolic exit paths:
  //   Phase 1 (`feasibleSmt2`, MUST be `sat`): at least one exit path is feasible under `preState`.
  //   Phase 2 (`mismatchSmt2`, MUST be `unsat`): for every feasible exit path, post-state matches `post`.
  const emittedDecls = new Set<string>();
  const pathImplications: string[] = [];
  const pathFeasibles: string[] = [];
  for (let i = 0; i < run.exits.length; i++) {
    const ex = run.exits[i] as Arm64SymState;
    if (ex.loc.kind !== "returned") {
      return { ok: false, code: "prove-diff-non-return", message: "differential fixture exited without ret" };
    }
    for (let d = 0; d < ex.decls.length; d++) {
      const dl = ex.decls[d] as string;
      if (!emittedDecls.has(dl)) {
        emittedDecls.add(dl);
        lines.push(dl);
      }
    }
    const hyp: string[] = [...ex.defs, ...ex.path];
    const eqs: string[] = [];
    for (let k = 0; k < checkRegs.length; k++) {
      const r = checkRegs[k] as number;
      if (r === 18) continue;
      const nm = ARM64_REG64[r] as string;
      eqs.push("(= " + (ex.regs.get(nm) as string) + " " + bv64Hex(post.regsLo[r] as number, post.regsHi[r] as number) + ")");
    }
    eqs.push("(= " + ex.nf + " " + ((post.nzcv & 0x80000000) !== 0 ? "true" : "false") + ")");
    eqs.push("(= " + ex.zf + " " + ((post.nzcv & 0x40000000) !== 0 ? "true" : "false") + ")");
    eqs.push("(= " + ex.cf + " " + ((post.nzcv & 0x20000000) !== 0 ? "true" : "false") + ")");
    eqs.push("(= " + ex.vf + " " + ((post.nzcv & 0x10000000) !== 0 ? "true" : "false") + ")");
    if (useNeon && post.vecs !== undefined && ex.vecs !== null) {
      for (let k = 0; k < checkVecs.length; k++) {
        const v = checkVecs[k] as number;
        const b = v * 4;
        eqs.push(
          "(= " + (ex.vecs.get(ARM64_REG_V[v] as string) as string) + " " +
            bv128Hex(post.vecs[b] as number, post.vecs[b + 1] as number, post.vecs[b + 2] as number, post.vecs[b + 3] as number) + ")",
        );
      }
    }
    if (post.memBytes !== undefined && checkMemAddrs.length > 0) {
      const postMap = new Map<number, number>();
      for (let m = 0; m < post.memBytes.length; m++) {
        const mb = post.memBytes[m] as { addr: number; byte: number };
        postMap.set(mb.addr, mb.byte);
      }
      for (let k = 0; k < checkMemAddrs.length; k++) {
        const a = checkMemAddrs[k] as number;
        const b = postMap.get(a);
        if (b !== undefined) {
          eqs.push("(= (select " + ex.mem + " " + bv64Int(a) + ") " + bv8Hex(b) + ")");
        }
      }
    }
    const postAll = eqs.length === 1 ? (eqs[0] as string) : "(and " + eqs.join(" ") + ")";
    if (hyp.length === 0) {
      pathImplications.push(postAll);
      pathFeasibles.push("true");
    } else {
      const hConj = hyp.length === 1 ? (hyp[0] as string) : "(and " + hyp.join(" ") + ")";
      pathImplications.push("(=> " + hConj + " " + postAll + ")");
      pathFeasibles.push(hConj);
    }
  }
  const anyFeasible = pathFeasibles.length === 1 ? (pathFeasibles[0] as string) : "(or " + pathFeasibles.join(" ") + ")";
  const allMatch = pathImplications.length === 1 ? (pathImplications[0] as string) : "(and " + pathImplications.join(" ") + ")";
  const feasibleSmt2 = [...lines, "(assert " + anyFeasible + ")", "(check-sat)"].join("\n") + "\n";
  const mismatchSmt2 = [...lines, "(assert (not " + allMatch + "))", "(check-sat)"].join("\n") + "\n";
  return { ok: true, smt2: mismatchSmt2, feasibleSmt2, mismatchSmt2 };
}

/**
 * Emits SMT-LIB2 entailment VCs proving that an AArch64 callee's proved `spec` entails the
 * caller-side `claimedCalleeEnsures` and that `callSiteRequires` + caller preconditions entail
 * the callee's `requires` and scalar parameter bounds.
 */
export function emitArm64CalleeSummaryEntailmentVcs(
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
    const actual = cBindings.paramBindings.get(eb.calleeParam);
    if (actual === undefined) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: `callee parameter '${eb.calleeParam}' is not bound to a register (expected '${eb.expectedReg}')`,
      };
    }
    const actualBase = canonicalArm64RegBase(actual.reg) ?? actual.reg;
    const expectedBase = canonicalArm64RegBase(eb.expectedReg) ?? eb.expectedReg;
    if (actualBase !== expectedBase) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: `callee parameter '${eb.calleeParam}' is bound to '${actual.reg}', not caller-assumed '${eb.expectedReg}'`,
      };
    }
    const expectedMinus = eb.expectedMinusReg ?? null;
    if (actual.minusReg !== expectedMinus) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: `callee parameter '${eb.calleeParam}' minus_reg binding is '${String(actual.minusReg)}', not caller-assumed '${String(expectedMinus)}'`,
      };
    }
  }

  const nextSym = { n: 0 };
  const termBudget = { remaining: MAX_TERM_CHARS };
  const cEntry = freshState("ce0", 0, false, nextSym, termBudget);
  const cPost = freshState("ce1", 0, false, nextSym, termBudget);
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
    callerStackWindow: null,
    paramBindings: cBindings.paramBindings,
    retBindings: cBindings.retBindings,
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
    if (rName.startsWith("x")) {
      cPreVars.set("__pre_w" + rName.slice(1), "((_ extract 31 0) " + rVal + ")");
    }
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
    const rEntry = freshState("rc0", 0, false, nextSym, termBudget);
    const rCall = freshState("rc1", 0, false, nextSym, termBudget);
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
      callerStackWindow: null,
      paramBindings: rBindings.paramBindings,
      retBindings: rBindings.retBindings,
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
      const pb = rBindings.paramBindings.get(p.name);
      if (pb === undefined) continue;
      const pt = readRegForSort(rEntry.st, pb.reg, p.kind === "int" ? p.sort : "u64");
      if (pt === null) continue;
      if (p.kind === "int") {
        if (p.min !== null) hypLines.push("(assert (bvuge " + pt + " " + u65ToSmt(p.min, p.sort) + "))");
        if (p.max !== null) hypLines.push("(assert (bvule " + pt + " " + u65ToSmt(p.max, p.sort) + "))");
        continue;
      }
      if (p.kind !== "ptr") continue;
      if (!p.nullable) hypLines.push("(assert (not (= " + pt + " " + bv64Int(0) + ")))");
      if (p.spanParam !== null) {
        const sp = readParamAsU64(rEntry.st, callerSpec, rBindings.paramBindings, p.spanParam);
        if (sp !== null) hypLines.push("(assert (bvuge (bvadd " + pt + " " + sp + ") " + pt + "))");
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
    const cAtCallCtx: LowerCtx = {
      spec: calleeSpec,
      entryState: rCall.st,
      curState: rCall.st,
      callerStackWindow: null,
      paramBindings: cBindings.paramBindings,
      retBindings: cBindings.retBindings,
      retExprs: cBindings.retExprs,
      letTerms: new Map<string, string>(),
      vars: new Map<string, string>(),
      accTerm: null,
      elemTerm: null,
      elem2Term: null,
      accSort: null,
      elemSort: null,
      foldFnNames: new Map<string, string>(),
      nextQuantId: { n: 0 },
      termBudget,
    };
    const reqGoals: string[] = [];
    for (let i = 0; i < calleeSpec.params.length; i++) {
      const p = calleeSpec.params[i] as SpecParam;
      if (p.kind !== "int") continue;
      const pb = cBindings.paramBindings.get(p.name);
      if (pb === undefined) continue;
      const pt = readRegForSort(rCall.st, pb.reg, p.sort);
      if (pt === null) return { ok: false, code: "prove-callee-requires-unentailed", message: `callee param '${p.name}' invalid` };
      if (p.min !== null) reqGoals.push("(bvuge " + pt + " " + u65ToSmt(p.min, p.sort) + ")");
      if (p.max !== null) reqGoals.push("(bvule " + pt + " " + u65ToSmt(p.max, p.sort) + ")");
    }
    for (let i = 0; i < calleeSpec.requires.length; i++) {
      const rq = lowerExprChecked(calleeSpec.requires[i] as SpecExpr, cAtCallCtx);
      if (rq === null) return { ok: false, code: "prove-callee-requires-unentailed", message: "cannot lower callee requires at call site" };
      reqGoals.push(rq.term);
    }
    if (reqGoals.length > 0) {
      const reqGoal = reqGoals.length === 1 ? (reqGoals[0] as string) : "(and " + reqGoals.join(" ") + ")";
      const vcReq = makeVc("vc_callsite_entails_callee_requires", "proof", [
        ...rHeader,
        ...hypLines,
        "(assert (not " + reqGoal + "))",
        "(check-sat)",
      ]);
      if (vcReq === null) return { ok: false, code: "prove-term-budget", message: "callee requires entailment VC exceeded size budget" };
      vcs.push(vcReq);
    }
  }
  return { ok: true, vcs };
}

export type Arm64EquivOrigPairQuery = {
  pairIndex: number;
  origPathIndex: number;
  newPathIndex: number;
  smt2: string;
  modelSmt2: string;
  watchVars: readonly string[];
};

export type Arm64EquivOrigEmitResult =
  | {
      ok: true;
      origPaths: number;
      newPaths: number;
      feasibleSmt2: string;
      pairQueries: Arm64EquivOrigPairQuery[];
    }
  | { ok: false; code: string; message: string };

const MAX_ARM64_EQUIV_PATH_PAIRS = 256;
const ARM64_EQUIV_PRESERVED_REGS: readonly string[] = [
  "sp", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
];

/**
 * Emits SMT-LIB2 bit-vector equivalence queries proving `forall inputs . Out(new) == Out(orig)`
 * across all acyclic execution paths of AArch64 `origBytes` and `newBytes` from a single shared
 * universally-quantified symbolic pre-state `s0`.
 */
export function emitArm64EquivOrigSmt2(
  origBytes: readonly number[],
  newBytes: readonly number[],
  opts: {
    argContractKind?: "opaque-ints" | "buf-len-to-u64" | "bytes-slice-to-u64" | "string-to-u64";
    ptrReg?: string;
    lenReg?: string;
    preservedRegs?: readonly string[];
    watchInputRegs?: readonly string[];
  } = {},
): Arm64EquivOrigEmitResult {
  const decOrig = decodeArm64Leaf(origBytes);
  if (!decOrig.ok) {
    return { ok: false, code: "prove-orig-decode-failed", message: `original decode failed: ${decOrig.message}` };
  }
  const decNew = decodeArm64Leaf(newBytes);
  if (!decNew.ok) {
    return { ok: false, code: "prove-new-decode-failed", message: `replacement decode failed: ${decNew.message}` };
  }

  const origMap = new Map<number, DecodedInsn>();
  for (let i = 0; i < decOrig.insns.length; i++) {
    const ins = decOrig.insns[i]!;
    origMap.set(ins.offset, ins);
  }
  const newMap = new Map<number, DecodedInsn>();
  for (let i = 0; i < decNew.insns.length; i++) {
    const ins = decNew.insns[i]!;
    newMap.set(ins.offset, ins);
  }

  const useNeon = routineUsesNeon(decOrig.insns) || routineUsesNeon(decNew.insns);
  const nextSym = { n: 0 };
  const termBudget = { remaining: MAX_TERM_CHARS };
  const entry = freshState("s0", 0, useNeon, nextSym, termBudget);

  const origRun = runAcyclic(origMap, origBytes, entry.st, new Set<number>());
  if (!origRun.ok) {
    return { ok: false, code: origRun.code, message: `original symbolic execution failed: ${origRun.message}` };
  }
  const newRun = runAcyclic(newMap, newBytes, entry.st, new Set<number>());
  if (!newRun.ok) {
    return { ok: false, code: newRun.code, message: `replacement symbolic execution failed: ${newRun.message}` };
  }
  if (origRun.exits.length === 0 || newRun.exits.length === 0) {
    return { ok: false, code: "prove-equiv-no-exits", message: "original or replacement produced zero return paths" };
  }
  const totalPairs = origRun.exits.length * newRun.exits.length;
  if (totalPairs > MAX_ARM64_EQUIV_PATH_PAIRS) {
    return {
      ok: false,
      code: "prove-equiv-path-explosion",
      message: `path pair count ${String(totalPairs)} exceeds ${String(MAX_ARM64_EQUIV_PATH_PAIRS)} cap`,
    };
  }

  // Always bound s0_sp away from 0 so `(bvsub s0_sp #x1000)` never wraps 64-bit unsigned arithmetic.
  const preAsserts: string[] = ["(assert (bvugt s0_sp #x0000000000010000))"];
  const argKind = opts.argContractKind ?? "opaque-ints";
  const ptrRegName = opts.ptrReg ?? "x0";
  const lenRegName = opts.lenReg ?? "x1";
  const preservedRegs = opts.preservedRegs ?? ARM64_EQUIV_PRESERVED_REGS;
  const watchInputRegs = opts.watchInputRegs ?? ["x0", "x1", "x2", "x3"];
  let s0Ptr: string | null = null;
  let s0Len: string | null = null;
  if (argKind !== "opaque-ints") {
    const pReg = entry.st.regs.get(ptrRegName);
    const lReg = entry.st.regs.get(lenRegName);
    if (pReg === undefined || lReg === undefined) {
      return {
        ok: false,
        code: "prove-equiv-unsupported-abi",
        message: `unsupported AArch64 buffer registers ptr="${ptrRegName}", len="${lenRegName}"`,
      };
    }
    s0Ptr = pReg;
    s0Len = lReg;
    preAsserts.push(`(assert (bvule ${s0Ptr} (bvsub #xffffffffffffffff ${s0Len})))`);
    // Callee local frame lies strictly below `s0_sp`; caller-stack buffers (`ptr >= s0_sp`) are valid!
    preAsserts.push(
      `(assert (or (= ${s0Len} #x0000000000000000) (bvule (bvadd ${s0Ptr} ${s0Len}) (bvsub s0_sp #x0000000000001000)) (bvuge ${s0Ptr} s0_sp)))`,
    );
  }

  const pairQueries: Arm64EquivOrigPairQuery[] = [];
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

      const oX0 = oEx.regs.get("x0") as string;
      const nX0 = nEx.regs.get("x0") as string;
      const eqTerms: string[] = [`(= ${oX0} ${nX0})`];
      for (let p = 0; p < preservedRegs.length; p++) {
        const regName = preservedRegs[p]!;
        const oReg = oEx.regs.get(regName);
        const nReg = nEx.regs.get(regName);
        if (oReg !== undefined && nReg !== undefined) {
          eqTerms.push(`(= ${oReg} ${nReg})`);
        }
      }
      // Enforce memory-access safety (bounds & read-only write contract) on EVERY recorded load/store
      // of BOTH original and replacement so unused faulting loads or unauthorized writes cannot prove.
      const addArm64MemAccessObligations = (accesses: readonly RecordedArm64MemAccess[]): void => {
        for (let m = 0; m < accesses.length; m++) {
          const acc = accesses[m]!;
          const wTerm = acc.widthExpr ?? bv64Int(acc.width);
          const noWrap = `(bvule ${acc.addr} (bvsub #xffffffffffffffff ${wTerm}))`;
          const inCalleeStack = `(and ${noWrap} (bvuge ${acc.addr} (bvsub s0_sp #x0000000000001000)) (bvule (bvadd ${acc.addr} ${wTerm}) s0_sp))`;
          if (acc.write || argKind === "opaque-ints" || s0Ptr === null || s0Len === null) {
            eqTerms.push(inCalleeStack);
          } else {
            const inBuf = `(and ${noWrap} (bvuge ${acc.addr} ${s0Ptr}) (bvule (bvadd ${acc.addr} ${wTerm}) (bvadd ${s0Ptr} ${s0Len})))`;
            eqTerms.push(`(or ${inCalleeStack} ${inBuf})`);
          }
        }
      };
      addArm64MemAccessObligations(oEx.memAccesses);
      addArm64MemAccessObligations(nEx.memAccesses);
      // Enforce post-state non-stack memory equality across ALL addresses outside the callee's
      // dead local stack `[s0_sp - 4096, s0_sp)` so dropped stores always produce a counterexample.
      eqTerms.push(`(= (select ${oEx.mem} equiv_mem_probe) (select ${nEx.mem} equiv_mem_probe))`);
      const postEq = eqTerms.length === 1 ? eqTerms[0]! : "(and " + eqTerms.join(" ") + ")";

      const watchVars: string[] = [];
      for (let w = 0; w < watchInputRegs.length; w++) {
        watchVars.push("s0_" + (watchInputRegs[w] as string));
      }
      watchVars.push("s0_sp", "equiv_orig_x0", "equiv_new_x0", "equiv_orig_sp", "equiv_new_sp");
      const bodyLines: string[] = [
        ...declLines,
        "(declare-const equiv_orig_x0 (_ BitVec 64))",
        "(declare-const equiv_new_x0 (_ BitVec 64))",
        "(declare-const equiv_orig_sp (_ BitVec 64))",
        "(declare-const equiv_new_sp (_ BitVec 64))",
        "(declare-const equiv_mem_probe (_ BitVec 64))",
        ...preAsserts,
        "(assert (or (bvult equiv_mem_probe (bvsub s0_sp #x0000000000001000)) (bvuge equiv_mem_probe s0_sp)))",
      ];
      for (let k = 0; k < hypTerms.length; k++) {
        bodyLines.push("(assert " + hypTerms[k]! + ")");
      }
      bodyLines.push(`(assert (= equiv_orig_x0 ${oX0}))`);
      bodyLines.push(`(assert (= equiv_new_x0 ${nX0}))`);
      bodyLines.push(`(assert (= equiv_orig_sp ${oEx.regs.get("sp") as string}))`);
      bodyLines.push(`(assert (= equiv_new_sp ${nEx.regs.get("sp") as string}))`);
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

