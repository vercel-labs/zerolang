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
import { decodeLeaf, type DecodedInsn, type MemAccess } from "../../verify/decode-x64.ts";
import { MAX_CUTPOINTS, canonicalX64RegBase, parseExtendedParamLoc, parseVecRegIndex, subRegForSort, validateX64LocForSort, type CalleeSummaryHint, type ExtendedParamLoc, type HintInvariant, type ProofHints } from "./hints.ts";
import type { RoutineSpec, SpecByteSpanRef, SpecExpr, SpecFold, SpecParam, SpecResult, SpecSort, U65 } from "./types.ts";

export type X64ProveOptions = {
  /** Callee summaries backed by verified/proved callees (never from untrusted hints). */
  verifiedCallees?: readonly CalleeSummaryHint[];
  /** Explicit out-of-slice continuation exits for standalone inline fragments (never interior offsets, never with contracts). */
  fragmentExits?: readonly number[];
  /** When true (`--mode side-channel`), emit only secret-erasure obligations rather than functional `ensures`. */
  eraseOnly?: boolean;
};

export type SmtVcKind = "non_vacuity" | "proof";

export type SmtVc = {
  name: string;
  kind: SmtVcKind;
  smt2: string;
  /** Optional sound quantifier-free weakening (∀-elimination on fold step axioms); `unsat` here guarantees `smt2` is `unsat`. */
  qfSmt2?: string;
  /** Optional sound quantifier-free weakening split parts (all parts `unsat` guarantees `smt2` is `unsat`). */
  qfParts?: string[];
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

const MAX_ACYCLIC_STEPS = 256;
const MAX_PATH_STATES = 64;
const MAX_TERM_CHARS = 262_144;
const MAX_VC_CHARS = 524_288;
const MAX_TOTAL_SMT_CHARS = 4_194_304;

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

/** Byte address `b` of the eight-byte return-address slot starting at `lo`. */
function retSlotByteAddr(lo: string, b: number): string {
  return b === 0 ? lo : "(bvadd " + lo + " " + bv64Int(b) + ")";
}

/** Byte `b` of the 64-bit return address `sym`. */
function retAddrByte(sym: string, b: number): string {
  return b === 0
    ? "((_ extract 7 0) " + sym + ")"
    : "((_ extract " + String(b * 8 + 7) + " " + String(b * 8) + ") " + sym + ")";
}

function bvLit(n: number, width: number): string {
  if (width === 64) return bv64Int(n);
  if (width === 32) return "#x" + hexPad(n >>> 0, 8);
  if (width === 16) return "#x" + hexPad(n & 0xffff, 4);
  if (width === 8) return "#x" + hexPad(n & 0xff, 2);
  if (width === 1) return (n & 1) !== 0 ? "#b1" : "#b0";
  return "(_ bv" + String(n >>> 0) + " " + String(width) + ")";
}

function u65ToSmt(u: U65, sort: SpecSort): string {
  if (sort === "u8") return "#x" + hexPad(u.lo & 0xff, 2);
  if (sort === "u32") return "#x" + hexPad(u.lo >>> 0, 8);
  if (sort === "u64") return bv64Hex(u.lo, u.hi);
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

type SsaDef = { sym: string; decl: string; def: string };

type VecMemRange = {
  mem: string;
  baseReg: string;
  disp: number;
  width: number;
  laneWidth: number;
  op: "raw" | "min" | "or";
  orMask?: string;
  addrExpr?: string;
};

type MaskRangeSummary = {
  mem: string;
  addr: string;
  baseExpr?: string;
  disp?: number;
  width: number;
  maskBits?: number;
  laneExact: boolean;
  targetByte: string;
  orMask?: string;
  addr2?: string;
  baseExpr2?: string;
  disp2?: number;
  targetByte2?: string;
  orMask2?: string;
  allZeroSym?: string;
};

type VecCmpRangeEntry = {
  laneWidth: number;
  summary: MaskRangeSummary;
};

type ExecLoc =
  | { kind: "at"; offset: number }
  | { kind: "returned" };

type MemAccessObligation = {
  kind: "read" | "write";
  addr: string;
  len: string;
  undefDecls: string[];
  ssaDefs: SsaDef[];
  path: string[];
};

type SymState = {
  regs: Map<string, string>;
  mem: string;
  cf: string;
  zf: string;
  sf: string;
  of: string;
  loc: ExecLoc;
  path: string[];
  undefDecls: string[];
  ssaDefs: SsaDef[];
  byteLanes: Map<string, string[]>;
  vecLanes: Map<number, string[]>;
  vecLutPtr: Map<number, { mem: string; ptr: string }>;
  vecQwords: Map<number, string[]>;
  vecMemRange: Map<number, VecMemRange>;
  vecCmpBits: Map<number, string[]>;
  vecCmpRange: Map<number, VecCmpRangeEntry>;
  kBits: Map<string, string[]>;
  kRange: Map<string, MaskRangeSummary>;
  gprBitLanes: Map<string, string[]>;
  gprRange: Map<string, MaskRangeSummary>;
  /** Extra safety obligations (e.g. non-zero divisor for `div`, `ret` stack balance) that must hold on this path. */
  safetyObligations: string[];
  /** Shared sink collecting pre-access memory-bounds obligations for the active acyclic run. */
  memCheckSink?: MemAccessObligation[];
  /** True when the state exited via a tail-call summary (skipping `ret` check). */
  tailExited?: boolean;
  nextSym: { n: number };
  termBudget: { remaining: number };
};

function recordMemAccess(st: SymState, addrRaw: string, lenTerm: string, kind: "read" | "write"): void {
  if (st.memCheckSink !== undefined) {
    st.memCheckSink.push({
      kind,
      addr: addrRaw,
      len: lenTerm,
      undefDecls: st.undefDecls.slice(),
      ssaDefs: st.ssaDefs.slice(),
      path: st.path.slice(),
    });
  }
}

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
  s.undefDecls.push(decl);
  chargeChars(s.termBudget, decl.length);
  return sym;
}

function freshUndefBv(s: SymState, w: number): string {
  const sym = "ub_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (_ BitVec " + String(w) + "))";
  s.undefDecls.push(decl);
  chargeChars(s.termBudget, decl.length);
  return sym;
}

function vecRegWidthLanes(name: string): number {
  if (name.startsWith("zmm")) return 64;
  if (name.startsWith("ymm")) return 32;
  return 16;
}

function getVecLanes(st: SymState, regName: string, numLanes: number): string[] {
  const idx = parseVecRegIndex(regName);
  let cur = st.vecLanes.get(idx);
  if (cur === undefined) {
    cur = [];
    const qws = st.vecQwords.get(idx);
    if (qws !== undefined) {
      for (let i = 0; i < 64; i++) {
        const q = i >>> 3;
        const b = i & 7;
        if (q < qws.length) {
          const qw = qws[q] as string;
          if (qw === "#x0000000000000000") {
            cur.push("#x00");
          } else {
            cur.push("((_ extract " + String(b * 8 + 7) + " " + String(b * 8) + ") " + qw + ")");
          }
        } else {
          cur.push(freshUndefBv(st, 8));
        }
      }
    } else {
      for (let i = 0; i < 64; i++) {
        cur.push(freshUndefBv(st, 8));
      }
    }
    st.vecLanes.set(idx, cur);
  }
  return cur.slice(0, numLanes);
}

function setVecLanes(st: SymState, regName: string, lanes: readonly string[], zeroUpper: boolean): void {
  const idx = parseVecRegIndex(regName);
  const full: string[] = [];
  if (zeroUpper) {
    for (let i = 0; i < 64; i++) {
      full.push(i < lanes.length ? (lanes[i] as string) : "#x00");
    }
  } else {
    const prev = getVecLanes(st, regName, 64);
    for (let i = 0; i < 64; i++) {
      full.push(i < lanes.length ? (lanes[i] as string) : (prev[i] as string));
    }
  }
  st.vecLanes.set(idx, full);
  st.vecLutPtr.delete(idx);
  st.vecQwords.delete(idx);
  st.vecMemRange.delete(idx);
  st.vecCmpBits.delete(idx);
  st.vecCmpRange.delete(idx);
}

function havocVecReg(st: SymState, idx: number): void {
  st.vecLanes.delete(idx);
  st.vecQwords.delete(idx);
  st.vecLutPtr.delete(idx);
  st.vecMemRange.delete(idx);
  st.vecCmpBits.delete(idx);
  st.vecCmpRange.delete(idx);
}

function getVecQwords(st: SymState, regName: string, count: number): string[] {
  const idx = parseVecRegIndex(regName);
  const existing = st.vecQwords.get(idx);
  if (existing !== undefined && existing.length >= count) {
    return existing.slice(0, count);
  }
  const byteLanes = st.vecLanes.get(idx);
  if (byteLanes !== undefined && byteLanes.length >= count * 8) {
    const qws: string[] = [];
    for (let q = 0; q < count; q++) {
      let out = byteLanes[q * 8 + 7] as string;
      for (let k = 6; k >= 0; k--) out = "(concat " + out + " " + (byteLanes[q * 8 + k] as string) + ")";
      qws.push(bindBv(st, 64, out));
    }
    st.vecQwords.set(idx, qws);
    return qws.slice();
  }
  const qws = existing ? existing.slice() : [];
  while (qws.length < count) {
    qws.push(freshUndefBv(st, 64));
  }
  if (idx >= 0) st.vecQwords.set(idx, qws);
  return qws.slice(0, count);
}

function setVecQwords(st: SymState, regName: string, qwords: readonly string[], zeroUpper: boolean): void {
  const idx = parseVecRegIndex(regName);
  const out = qwords.slice();
  if (zeroUpper) {
    while (out.length < 8) out.push("#x0000000000000000");
  } else {
    const prev = st.vecQwords.get(idx);
    if (prev !== undefined) {
      for (let i = out.length; i < prev.length; i++) out.push(prev[i] as string);
    }
  }
  st.vecQwords.set(idx, out);
  st.vecLanes.delete(idx);
  st.vecLutPtr.delete(idx);
  st.vecMemRange.delete(idx);
  st.vecCmpBits.delete(idx);
  st.vecCmpRange.delete(idx);
}

function loadVecLanes(st: SymState, mem: string, addrRaw: string, numLanes: number): string[] {
  const addr = bindBv(st, 64, addrRaw);
  recordMemAccess(st, addr, bv64Int(numLanes), "read");
  const out: string[] = [];
  for (let i = 0; i < numLanes; i++) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + bv64Int(i) + ")";
    out.push("(select " + mem + " " + a + ")");
  }
  return out;
}

function getMaskBits(st: SymState, kReg: string): string[] {
  let bits = st.kBits.get(kReg);
  if (bits === undefined) {
    bits = [];
    for (let i = 0; i < 64; i++) {
      bits.push(freshUndefBool(st));
    }
    st.kBits.set(kReg, bits);
  }
  return bits;
}

function packBitsToBv64(bits: readonly string[]): string {
  // Right-to-left concat of 64 1-bit flags into a 64-bit bit-vector.
  let out = "(ite " + (bits[63] as string) + " #b1 #b0)";
  for (let i = 62; i >= 0; i--) {
    out = "(concat " + out + " (ite " + (bits[i] as string) + " #b1 #b0))";
  }
  return out;
}

function allBitsFalseExpr(bits: readonly string[]): string {
  const parts: string[] = [];
  for (let i = 0; i < bits.length; i++) {
    parts.push("(not " + (bits[i] as string) + ")");
  }
  return "(and " + parts.join(" ") + ")";
}

function buildBsfChain(bits: readonly string[], w: number): string {
  const n = bits.length;
  let acc = bvLit(n - 1, w);
  for (let i = n - 2; i >= 0; i--) {
    acc = "(ite " + (bits[i] as string) + " " + bvLit(i, w) + " " + acc + ")";
  }
  return acc;
}

function buildPopcntBalanced(bits: readonly string[], w: number): string {
  let level: string[] = [];
  const one = bvLit(1, w);
  const zero = bvLit(0, w);
  for (let i = 0; i < bits.length; i++) {
    level.push("(ite " + (bits[i] as string) + " " + one + " " + zero + ")");
  }
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push("(bvadd " + (level[i] as string) + " " + (level[i + 1] as string) + ")");
      } else {
        next.push(level[i] as string);
      }
    }
    level = next;
  }
  return level[0] as string;
}

function bindBv(s: SymState, w: number, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const sym = "t_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (_ BitVec " + String(w) + "))";
  const def = "(= " + sym + " " + expr + ")";
  s.ssaDefs.push({ sym, decl, def });
  chargeChars(s.termBudget, decl.length + def.length);
  return sym;
}

function bindBool(s: SymState, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const sym = "tb_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " Bool)";
  const def = "(= " + sym + " " + expr + ")";
  s.ssaDefs.push({ sym, decl, def });
  chargeChars(s.termBudget, decl.length + def.length);
  return sym;
}

function bindMem(s: SymState, expr: string): string {
  if (isAtomicTerm(expr)) return expr;
  const sym = "tm_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  const decl = "(declare-const " + sym + " (Array (_ BitVec 64) (_ BitVec 8)))";
  const def = "(= " + sym + " " + expr + ")";
  s.ssaDefs.push({ sym, decl, def });
  chargeChars(s.termBudget, decl.length + def.length);
  return sym;
}

/**
 * Exact equisatisfiable pruning of unreferenced SSA temporaries (`t_N`, `tb_N`, `tm_N`):
 * walking backwards from `roots` retains every SSA definition reachable by `path` and `goal`.
 */
function pruneReachableSsa(ssaDefs: readonly SsaDef[], roots: readonly string[]): SsaDef[] {
  if (ssaDefs.length === 0) return [];
  const needed = new Set<string>();
  function scanTokens(text: string): void {
    let i = 0;
    while (i < text.length) {
      const c = text.charCodeAt(i);
      if (c === 0x74) {
        let j = i + 1;
        while (j < text.length) {
          const cj = text.charCodeAt(j);
          const isId =
            (cj >= 0x61 && cj <= 0x7a) ||
            (cj >= 0x30 && cj <= 0x39) ||
            cj === 0x5f;
          if (!isId) break;
          j += 1;
        }
        const tok = text.slice(i, j);
        if (tok.startsWith("t_") || tok.startsWith("tb_") || tok.startsWith("tm_")) {
          needed.add(tok);
        }
        i = j;
        continue;
      }
      i += 1;
    }
  }
  for (let i = 0; i < roots.length; i++) scanTokens(roots[i] as string);
  const kept: SsaDef[] = [];
  for (let i = ssaDefs.length - 1; i >= 0; i--) {
    const d = ssaDefs[i] as SsaDef;
    if (needed.has(d.sym)) {
      kept.push(d);
      scanTokens(d.def);
    }
  }
  kept.reverse();
  return kept;
}

function cloneState(st: SymState): SymState {
  const regs = new Map<string, string>();
  for (let i = 0; i < REG64_LIST.length; i++) {
    const r = REG64_LIST[i] as string;
    regs.set(r, st.regs.get(r) as string);
  }
  const vecLanes = new Map<number, string[]>();
  for (const [k, v] of st.vecLanes) vecLanes.set(k, v.slice());
  const vecLutPtr = new Map<number, { mem: string; ptr: string }>(st.vecLutPtr);
  const vecQwords = new Map<number, string[]>();
  for (const [k, v] of st.vecQwords) vecQwords.set(k, v.slice());
  const vecMemRange = new Map<number, VecMemRange>(st.vecMemRange);
  const vecCmpBits = new Map<number, string[]>();
  for (const [k, v] of st.vecCmpBits) vecCmpBits.set(k, v.slice());
  const vecCmpRange = new Map<number, VecCmpRangeEntry>(st.vecCmpRange);
  const kBits = new Map<string, string[]>();
  for (const [k, v] of st.kBits) kBits.set(k, v.slice());
  const kRange = new Map<string, MaskRangeSummary>(st.kRange);
  const gprBitLanes = new Map<string, string[]>();
  for (const [k, v] of st.gprBitLanes) gprBitLanes.set(k, v.slice());
  const gprRange = new Map<string, MaskRangeSummary>(st.gprRange);
  return {
    regs,
    mem: st.mem,
    cf: st.cf,
    zf: st.zf,
    sf: st.sf,
    of: st.of,
    loc: st.loc,
    path: st.path.slice(),
    undefDecls: st.undefDecls.slice(),
    ssaDefs: st.ssaDefs.slice(),
    byteLanes: new Map<string, string[]>(st.byteLanes),
    vecLanes,
    vecLutPtr,
    vecQwords,
    vecMemRange,
    vecCmpBits,
    vecCmpRange,
    kBits,
    kRange,
    gprBitLanes,
    gprRange,
    safetyObligations: st.safetyObligations.slice(),
    ...(st.memCheckSink !== undefined ? { memCheckSink: st.memCheckSink } : {}),
    ...(st.tailExited === true ? { tailExited: true } : {}),
    nextSym: st.nextSym,
    termBudget: st.termBudget,
  };
}

function freshState(prefix: string, pc: number, nextSym: { n: number }, termBudget: { remaining: number }): { st: SymState; decls: string[] } {
  const regs = new Map<string, string>();
  const decls: string[] = [];
  for (let i = 0; i < REG64_LIST.length; i++) {
    const r = REG64_LIST[i] as string;
    const sym = prefix + "_" + r;
    regs.set(r, sym);
    decls.push("(declare-const " + sym + " (_ BitVec 64))");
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
      regs, mem, cf, zf, sf, of, loc: { kind: "at", offset: pc }, path: [], undefDecls: [], ssaDefs: [],
      byteLanes: new Map<string, string[]>(),
      vecLanes: new Map<number, string[]>(),
      vecLutPtr: new Map<number, { mem: string; ptr: string }>(),
      vecQwords: new Map<number, string[]>(),
      vecMemRange: new Map<number, VecMemRange>(),
      vecCmpBits: new Map<number, string[]>(),
      vecCmpRange: new Map<number, VecCmpRangeEntry>(),
      kBits: new Map<string, string[]>(),
      kRange: new Map<string, MaskRangeSummary>(),
      gprBitLanes: new Map<string, string[]>(),
      gprRange: new Map<string, MaskRangeSummary>(),
      safetyObligations: [],
      nextSym, termBudget,
    },
    decls,
  };
}

function readReg(st: SymState, name: string): string | null {
  const info = lookupSubReg(name);
  if (info !== null) {
    const full = st.regs.get(info.base) as string;
    if (info.part === "full64") return full;
    if (info.part === "low32") return "((_ extract 31 0) " + full + ")";
    if (info.part === "low16") return "((_ extract 15 0) " + full + ")";
    if (info.part === "low8") {
      // Exact algebraic identity: extract(7, 0, concat(extract(63, 8, old), lo8)) === lo8.
      const pfx = "(= " + full + " (concat ((_ extract 63 8) ";
      for (let i = st.ssaDefs.length - 1; i >= 0; i--) {
        const sd = st.ssaDefs[i] as SsaDef;
        if (sd.sym === full) {
          if (sd.def.startsWith(pfx) && sd.def.endsWith("))")) {
            const closeHi = sd.def.indexOf(") ", pfx.length);
            if (closeHi > 0) return sd.def.slice(closeHi + 2, sd.def.length - 2);
          }
          break;
        }
      }
      return "((_ extract 7 0) " + full + ")";
    }
    return "((_ extract 15 8) " + full + ")";
  }
  // Support vector lane references in hints: `xmmN_bK` (u8, K=0..15), `xmmN_qK` (u64, K=0..1), `ymmN_qK` (u64, K=0..3).
  const uIdx = name.indexOf("_");
  if (uIdx > 3) {
    const vPart = name.slice(0, uIdx);
    const lPart = name.slice(uIdx + 1);
    const vIdx = parseVecRegIndex(vPart);
    if (vIdx >= 0) {
      if (lPart.startsWith("b")) {
        const bi = Number(lPart.slice(1));
        if (Number.isInteger(bi) && bi >= 0 && bi < 64) {
          const lanes = getVecLanes(st, vPart, bi + 1);
          return lanes[bi] as string;
        }
      } else if (lPart.startsWith("q")) {
        const qi = Number(lPart.slice(1));
        if (Number.isInteger(qi) && qi >= 0 && qi < 8) {
          const qw = getVecQwords(st, vPart, qi + 1);
          return qw[qi] as string;
        }
      }
    }
  }
  return null;
}

/** Extract exact 4 bytes of a 32-bit SMT term, folding constant `#xAABBCCDD` literals cleanly. */
function extractBytes4(st: SymState, term32: string): string[] {
  // Check if `term32` is `((_ extract 31 0) sym)` where `sym` is a constant `#x00000000AABBCCDD` or `((_ zero_extend 32) #xAABBCCDD)`
  let resolved = term32;
  const pfx32 = "((_ extract 31 0) ";
  if (resolved.startsWith(pfx32) && resolved.endsWith(")")) {
    const inner = resolved.slice(pfx32.length, resolved.length - 1);
    for (let i = st.ssaDefs.length - 1; i >= 0; i--) {
      const sd = st.ssaDefs[i] as SsaDef;
      if (sd.sym === inner) {
        const zPfx = "(= " + inner + " ((_ zero_extend 32) ";
        if (sd.def.startsWith(zPfx) && sd.def.endsWith("))")) {
          resolved = sd.def.slice(zPfx.length, sd.def.length - 2);
        }
        break;
      }
    }
  }
  if (resolved.startsWith("#x") && resolved.length === 10) {
    const hex = resolved.slice(2);
    return ["#x" + hex.slice(6, 8), "#x" + hex.slice(4, 6), "#x" + hex.slice(2, 4), "#x" + hex.slice(0, 2)];
  }
  const b = bindBv(st, 32, term32);
  return [
    bindBv(st, 8, "((_ extract 7 0) " + b + ")"),
    bindBv(st, 8, "((_ extract 15 8) " + b + ")"),
    bindBv(st, 8, "((_ extract 23 16) " + b + ")"),
    bindBv(st, 8, "((_ extract 31 24) " + b + ")"),
  ];
}

/** Extract exact 8 bytes of a 64-bit SMT term. */
function extractBytes8(st: SymState, term64: string): string[] {
  const b = bindBv(st, 64, term64);
  return [
    bindBv(st, 8, "((_ extract 7 0) " + b + ")"),
    bindBv(st, 8, "((_ extract 15 8) " + b + ")"),
    bindBv(st, 8, "((_ extract 23 16) " + b + ")"),
    bindBv(st, 8, "((_ extract 31 24) " + b + ")"),
    bindBv(st, 8, "((_ extract 39 32) " + b + ")"),
    bindBv(st, 8, "((_ extract 47 40) " + b + ")"),
    bindBv(st, 8, "((_ extract 55 48) " + b + ")"),
    bindBv(st, 8, "((_ extract 63 56) " + b + ")"),
  ];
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
  const bound = bindBv(st, 64, nextVal);
  st.regs.set(info.base, bound);
  const srcLanes = st.byteLanes.get(val);
  if (srcLanes !== undefined) {
    if (info.part === "full64" && srcLanes.length === 8) st.byteLanes.set(bound, srcLanes);
    else if (info.part === "low32" && srcLanes.length === 4) st.byteLanes.set(bound, srcLanes);
  }
  if (info.part === "full64") {
    const srcBitLanes = getGprBitLanes(st, val, 64);
    if (srcBitLanes !== null) st.gprBitLanes.set(bound, srcBitLanes);
    const srcRange = getGprRange(st, val, 64);
    if (srcRange !== null) st.gprRange.set(bound, srcRange);
  } else if (info.part === "low32") {
    const srcBitLanes = getGprBitLanes(st, val, 32);
    if (srcBitLanes !== null) st.gprBitLanes.set(bound, srcBitLanes);
    const srcRange = getGprRange(st, val, 32);
    if (srcRange !== null) st.gprRange.set(bound, srcRange);
  }
  return true;
}

function calcAddr(st: SymState, m: MemAccess): string | null {
  if (m.ripRelative) return null;
  const terms: string[] = [];
  if (m.base !== null) {
    const bv = st.regs.get(m.base);
    if (bv === undefined) return null;
    terms.push(bv);
  }
  if (m.index !== null) {
    const iv = st.regs.get(m.index);
    if (iv === undefined) return null;
    terms.push(m.scale === 1 ? iv : "(bvmul " + iv + " " + bv64Int(m.scale) + ")");
  }
  if (m.disp !== 0 || terms.length === 0) {
    terms.push(bv64Int(m.disp));
  }
  let acc = terms[0] as string;
  for (let i = 1; i < terms.length; i++) {
    acc = "(bvadd " + acc + " " + (terms[i] as string) + ")";
  }
  return acc;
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

function loadMemChecked(st: SymState, addrRaw: string, nb: number): string {
  recordMemAccess(st, addrRaw, bv64Int(nb), "read");
  return loadMem(st.mem, addrRaw, nb);
}

function storeMemChecked(st: SymState, addrRaw: string, val: string, nb: number): string {
  const addr = bindBv(st, 64, addrRaw);
  recordMemAccess(st, addr, bv64Int(nb), "write");
  return storeMem(st.mem, addr, val, nb);
}

function loadMemBound(st: SymState, mem: string, addrRaw: string, nb: number): string {
  const addr = bindBv(st, 64, addrRaw);
  recordMemAccess(st, addr, bv64Int(nb), "read");
  if (nb === 1) return "(select " + mem + " " + addr + ")";
  const lanes: string[] = [];
  for (let i = 0; i < nb; i++) {
    const a = i === 0 ? addr : "(bvadd " + addr + " " + bv64Int(i) + ")";
    lanes.push("(select " + mem + " " + a + ")");
  }
  let out = lanes[nb - 1] as string;
  for (let i = nb - 2; i >= 0; i--) {
    out = "(concat " + out + " " + (lanes[i] as string) + ")";
  }
  const sym = bindBv(st, nb * 8, out);
  st.byteLanes.set(sym, lanes);
  return sym;
}

function getByteLanes(st: SymState, term: string, w: number): string[] | null {
  const direct = st.byteLanes.get(term);
  if (direct !== undefined && direct.length * 8 === w) return direct;
  const pfx32 = "((_ extract 31 0) ";
  if (w === 32 && term.startsWith(pfx32) && term.endsWith(")")) {
    const inner = term.slice(pfx32.length, term.length - 1);
    const innerLanes = st.byteLanes.get(inner);
    if (innerLanes !== undefined && innerLanes.length >= 4) return innerLanes.slice(0, 4);
  }
  return null;
}

function setFlagsSub(st: SymState, aRaw: string, bRaw: string, rRaw: string, w: number): void {
  const aLanes = getByteLanes(st, aRaw, w);
  const bLanes = getByteLanes(st, bRaw, w);
  const a = bindBv(st, w, aRaw);
  const b = bindBv(st, w, bRaw);
  const r = bindBv(st, w, rRaw);
  st.cf = bindBool(st, "(bvult " + a + " " + b + ")");
  if (aLanes !== null && bLanes !== null && aLanes.length === bLanes.length) {
    const eqs: string[] = [];
    for (let i = 0; i < aLanes.length; i++) {
      eqs.push("(= " + (aLanes[i] as string) + " " + (bLanes[i] as string) + ")");
    }
    st.zf = bindBool(st, "(and " + eqs.join(" ") + ")");
  } else {
    st.zf = bindBool(st, "(= " + a + " " + b + ")");
  }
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

type StepResult = { ok: true; next: SymState[] } | { ok: false; code: string; message: string };

function getGprRange(st: SymState, term: string, testedBits: number): MaskRangeSummary | null {
  const direct = st.gprRange.get(term);
  if (direct !== undefined) {
    const mb = direct.maskBits ?? 64;
    return mb <= testedBits ? direct : null;
  }
  const pfx32 = "((_ extract 31 0) ";
  if (term.startsWith(pfx32) && term.endsWith(")")) {
    const inner = term.slice(pfx32.length, term.length - 1);
    const mr = st.gprRange.get(inner);
    if (mr !== undefined) {
      const mb = mr.maskBits ?? 64;
      return mb <= 32 && mb <= testedBits ? mr : null;
    }
  }
  const pfx16 = "((_ extract 15 0) ";
  if (term.startsWith(pfx16) && term.endsWith(")")) {
    const inner = term.slice(pfx16.length, term.length - 1);
    const mr = st.gprRange.get(inner);
    if (mr !== undefined) {
      const mb = mr.maskBits ?? 64;
      return mb <= 16 && mb <= testedBits ? mr : null;
    }
  }
  return null;
}

function uniformSplatByte(lanes: readonly string[]): string | null {
  if (lanes.length === 0) return null;
  const b0 = lanes[0] as string;
  for (let i = 1; i < lanes.length; i++) {
    if (lanes[i] !== b0) return null;
  }
  return b0;
}

function rangeMatchAt(mr: MaskRangeSummary, idxExpr: string): string {
  const a1 = "(bvadd " + mr.addr + " " + idxExpr + ")";
  const b1Raw = "(select " + mr.mem + " " + a1 + ")";
  const b1 = mr.orMask !== undefined ? "(bvor " + b1Raw + " " + mr.orMask + ")" : b1Raw;
  const p1 = "(= " + b1 + " " + mr.targetByte + ")";
  if (mr.addr2 === undefined || mr.targetByte2 === undefined) return p1;
  const a2 = "(bvadd " + mr.addr2 + " " + idxExpr + ")";
  const b2Raw = "(select " + mr.mem + " " + a2 + ")";
  const b2 = mr.orMask2 !== undefined ? "(bvor " + b2Raw + " " + mr.orMask2 + ")" : b2Raw;
  return "(and " + p1 + " (= " + b2 + " " + mr.targetByte2 + "))";
}

function rangeAllZeroExpr(s: SymState, mr: MaskRangeSummary): string {
  const qv = "vr_" + String(s.nextSym.n);
  s.nextSym.n += 1;
  return "(forall ((" + qv + " (_ BitVec 64))) (=> (bvult " + qv + " " + bv64Int(mr.width) + ") (not " + rangeMatchAt(mr, qv) + ")))";
}

function getVecCmpRange(st: SymState, idx: number, expectedLanes: number): MaskRangeSummary | undefined {
  const entry = st.vecCmpRange.get(idx);
  if (entry === undefined || entry.laneWidth !== expectedLanes) return undefined;
  if ((entry.summary.maskBits ?? 0) !== expectedLanes) return undefined;
  return entry.summary;
}

function setVecCmpRange(st: SymState, idx: number, laneWidth: number, summary: MaskRangeSummary): void {
  st.vecCmpRange.set(idx, { laneWidth, summary: { ...summary, maskBits: laneWidth } });
}

function mergeContiguousRanges(a: MaskRangeSummary | undefined, b: MaskRangeSummary | undefined): MaskRangeSummary | undefined {
  if (a === undefined || b === undefined) return undefined;
  if (a.mem !== b.mem || a.targetByte !== b.targetByte || a.orMask !== b.orMask) return undefined;
  if (a.targetByte2 !== b.targetByte2 || a.orMask2 !== b.orMask2) return undefined;
  if (a.baseExpr === undefined || b.baseExpr === undefined || a.baseExpr !== b.baseExpr) return undefined;
  if (a.disp === undefined || b.disp === undefined || a.disp + a.width !== b.disp) return undefined;
  if (a.addr2 !== undefined || b.addr2 !== undefined) {
    if (a.baseExpr2 === undefined || b.baseExpr2 === undefined || a.baseExpr2 !== b.baseExpr2) return undefined;
    if (a.disp2 === undefined || b.disp2 === undefined || a.disp2 + a.width !== b.disp2) return undefined;
  }
  const aMb = a.maskBits ?? 64;
  const bMb = b.maskBits ?? 64;
  const out: MaskRangeSummary = {
    mem: a.mem,
    addr: a.addr,
    baseExpr: a.baseExpr,
    disp: a.disp,
    width: a.width + b.width,
    maskBits: aMb > bMb ? aMb : bMb,
    laneExact: false,
    targetByte: a.targetByte,
  };
  if (a.orMask !== undefined) out.orMask = a.orMask;
  if (a.addr2 !== undefined) {
    out.addr2 = a.addr2;
    if (a.baseExpr2 !== undefined) out.baseExpr2 = a.baseExpr2;
    if (a.disp2 !== undefined) out.disp2 = a.disp2;
    if (a.targetByte2 !== undefined) out.targetByte2 = a.targetByte2;
  }
  if (a.orMask2 !== undefined) out.orMask2 = a.orMask2;
  return out;
}

function calcMemBaseNoDisp(st: SymState, mem: MemAccess): string | null {
  if (mem.ripRelative) return null;
  let term: string | null = null;
  if (mem.base !== null) term = st.regs.get(mem.base) as string;
  if (mem.index !== null) {
    const idx = st.regs.get(mem.index) as string;
    const scaled = mem.scale === 1 ? idx : "(bvmul " + idx + " " + bv64Int(mem.scale) + ")";
    term = term === null ? scaled : "(bvadd " + term + " " + scaled + ")";
  }
  return term;
}

function getRangeAllZeroSym(s: SymState, mr: MaskRangeSummary): string {
  if (mr.allZeroSym !== undefined) return mr.allZeroSym;
  const sym = bindBool(s, rangeAllZeroExpr(s, mr));
  mr.allZeroSym = sym;
  return sym;
}

function getGprBitLanes(st: SymState, term: string, testedBits: number): string[] | null {
  const direct = st.gprBitLanes.get(term);
  if (direct !== undefined) {
    return direct.length <= testedBits ? direct : direct.slice(0, testedBits);
  }
  const pfx32 = "((_ extract 31 0) ";
  if (term.startsWith(pfx32) && term.endsWith(")")) {
    const inner = term.slice(pfx32.length, term.length - 1);
    const innerBits = st.gprBitLanes.get(inner);
    if (innerBits !== undefined) {
      const keep = testedBits < 32 ? testedBits : 32;
      return innerBits.length <= keep ? innerBits : innerBits.slice(0, keep);
    }
  }
  const pfx16 = "((_ extract 15 0) ";
  if (term.startsWith(pfx16) && term.endsWith(")")) {
    const inner = term.slice(pfx16.length, term.length - 1);
    const innerBits = st.gprBitLanes.get(inner);
    if (innerBits !== undefined) {
      const keep = testedBits < 16 ? testedBits : 16;
      return innerBits.length <= keep ? innerBits : innerBits.slice(0, keep);
    }
  }
  const pfx8 = "((_ extract 7 0) ";
  if (term.startsWith(pfx8) && term.endsWith(")")) {
    const inner = term.slice(pfx8.length, term.length - 1);
    const innerBits = st.gprBitLanes.get(inner);
    if (innerBits !== undefined) {
      const keep = testedBits < 8 ? testedBits : 8;
      return innerBits.length <= keep ? innerBits : innerBits.slice(0, keep);
    }
  }
  return null;
}

function stepInsn(
  st: SymState,
  ins: DecodedInsn,
  rawBytes: readonly number[],
  allowedExternalTargets: Set<number>,
): StepResult {
  const codeLen = rawBytes.length;
  const op = ins.opName;
  const w = ins.opWidth;
  const nxt = ins.offset + ins.length;
  const mem = ins.memAccess.length > 0 ? (ins.memAccess[0] as MemAccess) : null;

  if (op === "nop") {
    const s = cloneState(st);
    s.loc = { kind: "at", offset: nxt };
    return { ok: true, next: [s] };
  }
  if (op === "ret") {
    const s = cloneState(st);
    s.loc = { kind: "returned" };
    // Soundness: `ret` pops the 8-byte return address at `[s0_rsp, s0_rsp + 8)`, so every
    // returning path must restore `rsp == s0_rsp` and preserve the saved return-address bytes.
    s.safetyObligations.push("(= " + (s.regs.get("rsp") as string) + " s0_rsp)");
    if (s.mem !== "s0_mem") {
      for (let rb = 0; rb < 8; rb++) {
        const ra = rb === 0 ? "s0_rsp" : "(bvadd s0_rsp " + bv64Int(rb) + ")";
        s.safetyObligations.push("(= (select " + s.mem + " " + ra + ") (select s0_mem " + ra + "))");
      }
    }
    return { ok: true, next: [s] };
  }
  if (op === "jmp") {
    if (ins.branchTarget === null) return { ok: false, code: "prove-unmodeled-insn", message: `indirect jmp at 0x${ins.offset.toString(16)}` };
    if ((ins.branchTarget < 0 || ins.branchTarget >= codeLen) && !allowedExternalTargets.has(ins.branchTarget)) {
      return {
        ok: false,
        code: "prove-invalid-target",
        message: `jmp target ${String(ins.branchTarget)} at 0x${ins.offset.toString(16)} is outside routine slice [0, ${String(codeLen)})`,
      };
    }
    const s = cloneState(st);
    s.loc = { kind: "at", offset: ins.branchTarget };
    return { ok: true, next: [s] };
  }
  if (op === "jcc") {
    if (ins.condition === null || ins.branchTarget === null) {
      return { ok: false, code: "prove-unmodeled-insn", message: `malformed jcc at 0x${ins.offset.toString(16)}` };
    }
    if ((ins.branchTarget < 0 || ins.branchTarget >= codeLen) && !allowedExternalTargets.has(ins.branchTarget)) {
      return {
        ok: false,
        code: "prove-invalid-target",
        message: `jcc target ${String(ins.branchTarget)} at 0x${ins.offset.toString(16)} is outside routine slice [0, ${String(codeLen)})`,
      };
    }
    const c = evalCond(st, ins.condition);
    if (c === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled jcc condition '${ins.condition}'` };
    const t = cloneState(st);
    t.path.push(c);
    t.loc = { kind: "at", offset: ins.branchTarget };
    const f = cloneState(st);
    f.path.push("(not " + c + ")");
    f.loc = { kind: "at", offset: nxt };
    return { ok: true, next: [t, f] };
  }

  const s = cloneState(st);
  s.loc = { kind: "at", offset: nxt };

  if (op === "clc") { s.cf = "false"; return { ok: true, next: [s] }; }
  if (op === "stc") { s.cf = "true"; return { ok: true, next: [s] }; }

  if (op === "push") {
    const reg = ins.readsRegs[0];
    if (reg === undefined) return { ok: false, code: "prove-unmodeled-insn", message: `push without register at 0x${ins.offset.toString(16)}` };
    const v = s.regs.get(reg);
    if (v === undefined) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled push reg '${reg}'` };
    const newRsp = bindBv(s, 64, "(bvsub " + (s.regs.get("rsp") as string) + " " + bv64Int(8) + ")");
    s.regs.set("rsp", newRsp);
    s.mem = bindMem(s, storeMemChecked(s, newRsp, v, 8));
    return { ok: true, next: [s] };
  }
  if (op === "pop") {
    if (ins.dstReg === null) return { ok: false, code: "prove-unmodeled-insn", message: `pop without dstReg at 0x${ins.offset.toString(16)}` };
    const curRsp = s.regs.get("rsp") as string;
    const val = loadMemChecked(s, curRsp, 8);
    s.regs.set("rsp", bindBv(s, 64, "(bvadd " + curRsp + " " + bv64Int(8) + ")"));
    if (!writeReg(s, ins.dstReg, val)) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled pop dst '${ins.dstReg}'` };
    return { ok: true, next: [s] };
  }

  if (op === "mov") {
    if (ins.dstReg !== null && mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null || (mem.width !== 1 && mem.width !== 2 && mem.width !== 4 && mem.width !== 8)) {
        return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mov load at 0x${ins.offset.toString(16)}` };
      }
      if (!writeReg(s, ins.dstReg, loadMemBound(s, s.mem, addr, mem.width))) {
        return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mov dst '${ins.dstReg}'` };
      }
      return { ok: true, next: [s] };
    }
    if (ins.dstReg === null && mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null || (mem.width !== 1 && mem.width !== 2 && mem.width !== 4 && mem.width !== 8)) {
        return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mov store at 0x${ins.offset.toString(16)}` };
      }
      let sv: string | null = null;
      if (ins.srcReg !== null) sv = readReg(s, ins.srcReg);
      else if (ins.immediate !== null) sv = bvLit(ins.immediate, mem.width * 8);
      if (sv === null) return { ok: false, code: "prove-unmodeled-insn", message: `mov store missing source/immediate at 0x${ins.offset.toString(16)}` };
      s.mem = bindMem(s, storeMemChecked(s, addr, bindBv(s, mem.width * 8, sv), mem.width));
      return { ok: true, next: [s] };
    }
    if (ins.dstReg !== null && ins.srcReg !== null) {
      const sv = readReg(s, ins.srcReg);
      if (sv === null || !writeReg(s, ins.dstReg, sv)) {
        return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mov regs at 0x${ins.offset.toString(16)}` };
      }
      return { ok: true, next: [s] };
    }
    if (ins.dstReg !== null && ins.immediate !== null) {
      if (!writeReg(s, ins.dstReg, bvLit(ins.immediate, w))) {
        return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mov imm at 0x${ins.offset.toString(16)}` };
      }
      return { ok: true, next: [s] };
    }
    return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mov (null 64-bit immediate) at 0x${ins.offset.toString(16)}` };
  }

  if (op === "movzx" || op === "movsx") {
    if (ins.dstReg === null) return { ok: false, code: "prove-unmodeled-insn", message: `${op} missing dstReg` };
    let sv: string | null = null;
    let sw: number = ins.srcWidth;
    if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} addr` };
      sv = loadMemChecked(s, addr, mem.width);
      sw = mem.width * 8;
    } else if (ins.srcReg !== null) {
      sv = readReg(s, ins.srcReg);
      const info = lookupSubReg(ins.srcReg);
      if (info !== null) sw = info.width;
    }
    if (sv === null || w <= sw) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} widths` };
    const ext = op === "movzx" ? "zero_extend" : "sign_extend";
    const val = "((_ " + ext + " " + String(w - sw) + ") " + sv + ")";
    if (!writeReg(s, ins.dstReg, val)) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} dst` };
    return { ok: true, next: [s] };
  }

  if (op === "lea") {
    if (ins.dstReg === null || mem === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled lea` };
    const addr = calcAddr(s, mem);
    if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled lea addr` };
    const val = w === 64 ? addr : "((_ extract " + String(w - 1) + " 0) " + addr + ")";
    if (!writeReg(s, ins.dstReg, val)) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled lea dst` };
    return { ok: true, next: [s] };
  }

  if (op === "add" || op === "sub" || op === "and" || op === "or" || op === "xor") {
    const bvOp = op === "add" ? "bvadd" : op === "sub" ? "bvsub" : op === "and" ? "bvand" : op === "or" ? "bvor" : "bvxor";
    let a: string | null = null;
    let b: string | null = null;
    let dstAddr: string | null = null;
    let dstWidth = w;
    if (ins.dstReg === null && mem !== null) {
      dstAddr = calcAddr(s, mem);
      if (dstAddr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} mem addr` };
      dstWidth = mem.width * 8;
      a = loadMemChecked(s, dstAddr, mem.width);
      b = ins.srcReg !== null ? readReg(s, ins.srcReg) : ins.immediate !== null ? bvLit(ins.immediate, dstWidth) : null;
    } else if (ins.dstReg !== null) {
      a = readReg(s, ins.dstReg);
      if (mem !== null) {
        const addr = calcAddr(s, mem);
        if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} src addr` };
        b = loadMemChecked(s, addr, mem.width);
      } else if (ins.srcReg !== null) {
        b = readReg(s, ins.srcReg);
      } else if (ins.immediate !== null) {
        b = bvLit(ins.immediate, w);
      }
    }
    if (a === null || b === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} operands at 0x${ins.offset.toString(16)}` };
    const r = op === "xor" && dstAddr === null && ins.dstReg !== null && ins.srcReg !== null && ins.dstReg === ins.srcReg
      ? bvLit(0, dstWidth)
      : bindBv(s, dstWidth, "(" + bvOp + " " + a + " " + b + ")");
    if (dstAddr !== null && mem !== null) {
      s.mem = bindMem(s, storeMemChecked(s, dstAddr, r, mem.width));
    } else if (ins.dstReg !== null) {
      if (!writeReg(s, ins.dstReg, r)) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} dst` };
    }
    if (op === "add") setFlagsAdd(s, a, b, r, dstWidth);
    else if (op === "sub") setFlagsSub(s, a, b, r, dstWidth);
    else setFlagsLogic(s, r, dstWidth);
    return { ok: true, next: [s] };
  }

  if (op === "inc" || op === "dec") {
    const oldCf = s.cf;
    const one = bvLit(1, w);
    if (ins.dstReg !== null) {
      const a = readReg(s, ins.dstReg);
      if (a === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
      const r = "(" + (op === "inc" ? "bvadd" : "bvsub") + " " + a + " " + one + ")";
      writeReg(s, ins.dstReg, r);
      if (op === "inc") setFlagsAdd(s, a, one, r, w);
      else setFlagsSub(s, a, one, r, w);
      s.cf = oldCf;
      return { ok: true, next: [s] };
    }
    return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mem ${op}` };
  }

  if (op === "neg" || op === "not") {
    if (ins.dstReg === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mem ${op}` };
    const a = readReg(s, ins.dstReg);
    if (a === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    if (op === "not") {
      writeReg(s, ins.dstReg, "(bvnot " + a + ")");
    } else {
      const zero = bvLit(0, w);
      const r = "(bvneg " + a + ")";
      writeReg(s, ins.dstReg, r);
      setFlagsSub(s, zero, a, r, w);
      s.cf = "(not (= " + a + " " + zero + "))";
    }
    return { ok: true, next: [s] };
  }

  if (op === "cmp" || op === "test") {
    let a: string | null = null;
    let b: string | null = null;
    let cw = w;
    if (ins.dstReg === null && mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} mem` };
      cw = mem.width * 8;
      a = loadMemChecked(s, addr, mem.width);
      b = ins.srcReg !== null ? readReg(s, ins.srcReg) : ins.immediate !== null ? bvLit(ins.immediate, cw) : null;
    } else if (ins.dstReg !== null) {
      a = readReg(s, ins.dstReg);
      if (mem !== null) {
        const addr = calcAddr(s, mem);
        if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} src mem` };
        b = loadMemBound(s, s.mem, addr, mem.width);
      } else if (ins.srcReg !== null) {
        b = readReg(s, ins.srcReg);
      } else if (ins.immediate !== null) {
        b = bvLit(ins.immediate, w);
      }
    }
    if (a === null || b === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} operands` };
    if (op === "cmp") setFlagsSub(s, a, b, "(bvsub " + a + " " + b + ")", cw);
    else {
      // Fast-path `test r, r` when `r` carries an exact contiguous-range mask summary
      // (avoids 64- or 256-way array Ackermann explosion in Z3 while remaining 100% bit-exact).
      const aRange = a === b ? getGprRange(s, a, cw) : null;
      const aBits = a === b ? getGprBitLanes(s, a, cw) : null;
      if (aRange !== null) {
        s.cf = "false";
        s.of = "false";
        s.zf = getRangeAllZeroSym(s, aRange);
        s.sf = freshUndefBool(s);
      } else if (aBits !== null) {
        s.cf = "false";
        s.of = "false";
        s.zf = bindBool(s, allBitsFalseExpr(aBits));
        s.sf = aBits.length === cw ? bindBool(s, aBits[cw - 1] as string) : "false";
      } else {
        setFlagsLogic(s, "(bvand " + a + " " + b + ")", cw);
      }
    }
    return { ok: true, next: [s] };
  }

  if (op === "shl" || op === "shr" || op === "sar") {
    if (ins.dstReg === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled mem ${op}` };
    const aRaw = readReg(s, ins.dstReg);
    if (aRaw === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const a = bindBv(s, w, aRaw);
    const mask = w === 64 ? 63 : 31;
    const bvOp = op === "shl" ? "bvshl" : op === "shr" ? "bvlshr" : "bvashr";
    const zero = bvLit(0, w);
    const one = bvLit(1, w);
    const msbA = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + a + ")";

    if (ins.immediate !== null) {
      const k = ins.immediate & mask;
      const cnt = bvLit(k, w);
      const r = bindBv(s, w, "(" + bvOp + " " + a + " " + cnt + ")");
      writeReg(s, ins.dstReg, r);
      if (k === 0) {
        // Intel SDM: count == 0 leaves all flags unchanged.
        return { ok: true, next: [s] };
      }
      const msbR = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";
      s.zf = bindBool(s, "(= " + r + " " + zero + ")");
      s.sf = bindBool(s, "(= " + msbR + " #b1)");
      if (k < w) {
        const km1 = bvLit(k - 1, w);
        const cfExpr =
          op === "shl"
            ? "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") (bvshl " + a + " " + km1 + ")) #b1)"
            : "(= ((_ extract 0 0) (" + bvOp + " " + a + " " + km1 + ")) #b1)";
        s.cf = bindBool(s, cfExpr);
      } else {
        s.cf = freshUndefBool(s);
      }
      if (k === 1) {
        const ofExpr =
          op === "shl"
            ? "(not (= " + msbR + " " + msbA + "))"
            : op === "shr"
              ? "(= " + msbA + " #b1)"
              : "false";
        s.of = bindBool(s, ofExpr);
      } else {
        s.of = freshUndefBool(s);
      }
      return { ok: true, next: [s] };
    }

    const cl = "((_ extract 7 0) " + (s.regs.get("rcx") as string) + ")";
    const maskedCl = "(bvand " + cl + " " + bvLit(mask, 8) + ")";
    const cnt = bindBv(s, w, w === 8 ? maskedCl : "((_ zero_extend " + String(w - 8) + ") " + maskedCl + ")");
    const r = bindBv(s, w, "(" + bvOp + " " + a + " " + cnt + ")");
    writeReg(s, ins.dstReg, r);
    const msbR = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";
    const isZero = "(= " + cnt + " " + zero + ")";
    const isOne = "(= " + cnt + " " + one + ")";
    const cntM1 = "(bvsub " + cnt + " " + one + ")";
    const definedCf =
      op === "shl"
        ? "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") (bvshl " + a + " " + cntM1 + ")) #b1)"
        : "(= ((_ extract 0 0) (" + bvOp + " " + a + " " + cntM1 + ")) #b1)";
    const definedOf1 =
      op === "shl"
        ? "(not (= " + msbR + " " + msbA + "))"
        : op === "shr"
          ? "(= " + msbA + " #b1)"
          : "false";
    s.zf = bindBool(s, "(ite " + isZero + " " + st.zf + " (= " + r + " " + zero + "))");
    s.sf = bindBool(s, "(ite " + isZero + " " + st.sf + " (= " + msbR + " #b1))");
    if (w === 32 || w === 64) {
      s.cf = bindBool(s, "(ite " + isZero + " " + st.cf + " " + definedCf + ")");
    } else {
      const undefCf = freshUndefBool(s);
      s.cf = bindBool(s, "(ite " + isZero + " " + st.cf + " (ite (bvult " + cnt + " " + bvLit(w, w) + ") " + definedCf + " " + undefCf + "))");
    }
    const undefOf = freshUndefBool(s);
    s.of = bindBool(s, "(ite " + isZero + " " + st.of + " (ite " + isOne + " " + definedOf1 + " " + undefOf + "))");
    return { ok: true, next: [s] };
  }

  if (op === "setcc") {
    if (ins.dstReg === null || ins.condition === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled setcc` };
    const c = evalCond(st, ins.condition);
    if (c === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled setcc '${ins.condition}'` };
    writeReg(s, ins.dstReg, "(ite " + c + " #x01 #x00)");
    return { ok: true, next: [s] };
  }

  if (op === "cmovcc") {
    if (ins.dstReg === null || ins.condition === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled cmovcc` };
    const c = evalCond(st, ins.condition);
    const oldVal = readReg(s, ins.dstReg);
    let srcVal: string | null = null;
    if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr !== null) srcVal = loadMemChecked(s, addr, mem.width);
    } else if (ins.srcReg !== null) {
      srcVal = readReg(s, ins.srcReg);
    }
    if (c === null || oldVal === null || srcVal === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled cmovcc` };
    writeReg(s, ins.dstReg, "(ite " + c + " " + srcVal + " " + oldVal + ")");
    return { ok: true, next: [s] };
  }

  if (op === "imul" && ins.dstReg !== null) {
    let lhsRaw: string | null = null;
    let rhsRaw: string | null = null;
    if (ins.immediate !== null) {
      // Three-operand IMUL: `imul r, r/m, imm` -> `r = r/m * imm`
      rhsRaw = bvLit(ins.immediate, w);
      if (ins.srcReg !== null) {
        lhsRaw = readReg(s, ins.srcReg);
      } else if (mem !== null) {
        if (mem.width * 8 !== w) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled imul mem width at 0x${ins.offset.toString(16)}` };
        }
        const addr = calcAddr(s, mem);
        if (addr !== null) lhsRaw = loadMemChecked(s, addr, mem.width);
      } else {
        lhsRaw = readReg(s, ins.dstReg);
      }
    } else {
      // Two-operand IMUL: `imul r, r/m` -> `r = r * r/m`
      lhsRaw = readReg(s, ins.dstReg);
      if (ins.srcReg !== null) {
        rhsRaw = readReg(s, ins.srcReg);
      } else if (mem !== null) {
        if (mem.width * 8 !== w) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled imul mem width at 0x${ins.offset.toString(16)}` };
        }
        const addr = calcAddr(s, mem);
        if (addr !== null) rhsRaw = loadMemChecked(s, addr, mem.width);
      }
    }
    if (lhsRaw === null || rhsRaw === null) {
      return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled imul at 0x${ins.offset.toString(16)}` };
    }
    const lhs = bindBv(s, w, lhsRaw);
    const rhs = bindBv(s, w, rhsRaw);
    const r = bindBv(s, w, "(bvmul " + lhs + " " + rhs + ")");
    writeReg(s, ins.dstReg, r);
    // Intel SDM IMUL: CF=OF=1 iff signed full 2w-bit product differs from sign-extended w-bit result; ZF/SF undefined.
    const fullProd = "(bvmul ((_ sign_extend " + String(w) + ") " + lhs + ") ((_ sign_extend " + String(w) + ") " + rhs + "))";
    const ovf = bindBool(s, "(not (= ((_ sign_extend " + String(w) + ") " + r + ") " + fullProd + "))");
    s.cf = ovf;
    s.of = ovf;
    s.zf = freshUndefBool(s);
    s.sf = freshUndefBool(s);
    return { ok: true, next: [s] };
  }

  if ((op === "bsf" || op === "tzcnt") && ins.dstReg !== null) {
    let srcRaw: string | null = null;
    if (ins.srcReg !== null) srcRaw = readReg(s, ins.srcReg);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr !== null) srcRaw = loadMemBound(s, s.mem, addr, mem.width);
    }
    if (srcRaw === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} at 0x${ins.offset.toString(16)}` };
    // Exact contiguous-range `bsf`/`tzcnt` when `src` carries a `MaskRangeSummary`
    // (100% mathematically identical to bit-level bsf on `vpcmpeqb`/`pcmpeqb`, avoiding 64-way expansion).
    const mr = getGprRange(s, srcRaw, w);
    if (mr !== null && mr.laneExact && mr.width <= w && mr.width === (mr.maskBits ?? 64)) {
      const isZero = getRangeAllZeroSym(s, mr);
      const idx = freshUndefBv(s, w);
      const idx64 = w === 64 ? idx : "((_ zero_extend " + String(64 - w) + ") " + idx + ")";
      const qv = "bf_" + String(s.nextSym.n);
      s.nextSym.n += 1;
      s.path.push(
        "(=> (not " + isZero + ") (and (bvult " + idx64 + " " + bv64Int(mr.width) + ") " + rangeMatchAt(mr, idx64) + " (forall ((" + qv + " (_ BitVec 64))) (=> (bvult " + qv + " " + idx64 + ") (not " + rangeMatchAt(mr, qv) + ")))))",
      );
      if (op === "bsf") {
        writeReg(s, ins.dstReg, idx);
        s.zf = isZero;
        s.cf = freshUndefBool(s);
        s.sf = freshUndefBool(s);
        s.of = freshUndefBool(s);
      } else {
        const res = bindBv(s, w, "(ite " + isZero + " " + bvLit(w, w) + " " + idx + ")");
        writeReg(s, ins.dstReg, res);
        s.cf = isZero;
        s.zf = bindBool(s, "(= " + res + " " + bvLit(0, w) + ")");
        s.sf = freshUndefBool(s);
        s.of = freshUndefBool(s);
      }
      return { ok: true, next: [s] };
    }
    const bitLanes = getGprBitLanes(s, srcRaw, w);
    let bits: string[];
    if (bitLanes !== null) {
      bits = bitLanes;
    } else {
      const srcBound = bindBv(s, w, srcRaw);
      bits = [];
      for (let i = 0; i < w; i++) {
        bits.push("(= ((_ extract " + String(i) + " " + String(i) + ") " + srcBound + ") #b1)");
      }
    }
    const isZero = bindBool(s, allBitsFalseExpr(bits));
    const idxExpr = buildBsfChain(bits, w);
    if (op === "bsf") {
      const undefDst = freshUndefBv(s, w);
      const res = bindBv(s, w, "(ite " + isZero + " " + undefDst + " " + idxExpr + ")");
      writeReg(s, ins.dstReg, res);
      s.zf = isZero;
      s.cf = freshUndefBool(s);
      s.sf = freshUndefBool(s);
      s.of = freshUndefBool(s);
    } else {
      const res = bindBv(s, w, "(ite " + isZero + " " + bvLit(w, w) + " " + idxExpr + ")");
      writeReg(s, ins.dstReg, res);
      s.cf = isZero;
      s.zf = bindBool(s, "(= " + res + " " + bvLit(0, w) + ")");
      s.sf = freshUndefBool(s);
      s.of = freshUndefBool(s);
    }
    return { ok: true, next: [s] };
  }

  if (op === "popcnt" && ins.dstReg !== null) {
    let srcRaw: string | null = null;
    if (ins.srcReg !== null) srcRaw = readReg(s, ins.srcReg);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr !== null) srcRaw = loadMemBound(s, s.mem, addr, mem.width);
    }
    if (srcRaw === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled popcnt at 0x${ins.offset.toString(16)}` };
    const bitLanes = getGprBitLanes(s, srcRaw, w);
    let bits: string[];
    if (bitLanes !== null) {
      bits = bitLanes;
    } else {
      const srcBound = bindBv(s, w, srcRaw);
      bits = [];
      for (let i = 0; i < w; i++) {
        bits.push("(= ((_ extract " + String(i) + " " + String(i) + ") " + srcBound + ") #b1)");
      }
    }
    // For 64-bit popcnt, bind eight 8-lane chunk sums (`c_0..c_7`) and sum them left-to-right so
    // fold-equivalence VCs can prove each 8-byte chunk independently in ~30 ms (zero SAT cliff).
    let cntExpr: string;
    if (bits.length === 64 && w === 64) {
      const chunks: string[] = [];
      for (let m = 0; m < 8; m++) {
        chunks.push(bindBv(s, 64, buildPopcntBalanced(bits.slice(m * 8, m * 8 + 8), 64)));
      }
      let acc = chunks[0] as string;
      for (let m = 1; m < 8; m++) {
        acc = "(bvadd " + acc + " " + (chunks[m] as string) + ")";
      }
      cntExpr = bindBv(s, 64, acc);
    } else {
      cntExpr = bindBv(s, w, buildPopcntBalanced(bits, w));
    }
    writeReg(s, ins.dstReg, cntExpr);
    s.zf = bindBool(s, allBitsFalseExpr(bits));
    s.cf = "false";
    s.sf = "false";
    s.of = "false";
    return { ok: true, next: [s] };
  }

  if (op === "scasb") {
    // Only `repne scasb` (f2 ae) with DF == 0 (guaranteed by System V AMD64 ABI; std is forbidden).
    if (rawBytes[ins.offset] !== 0xf2) {
      return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled non-repne scasb at 0x${ins.offset.toString(16)}` };
    }
    const rdi0 = s.regs.get("rdi") as string;
    const rcx0 = s.regs.get("rcx") as string;
    const al = readReg(s, "al") as string;
    const zero64 = bv64Int(0);
    const one64 = bv64Int(1);

    // Branch 0: rcx == 0 -> no-op
    const sZero = cloneState(s);
    sZero.path.push("(= " + rcx0 + " " + zero64 + ")");

    // Branch 1: rcx > 0 and byte found at first index k < rcx
    const sFound = cloneState(s);
    const k = freshUndefBv(sFound, 64);
    const qv = "sc_" + String(sFound.nextSym.n);
    sFound.nextSym.n += 1;
    sFound.path.push("(bvugt " + rcx0 + " " + zero64 + ")");
    sFound.path.push("(bvult " + k + " " + rcx0 + ")");
    sFound.path.push("(= (select " + sFound.mem + " (bvadd " + rdi0 + " " + k + ")) " + al + ")");
    sFound.path.push("(forall ((" + qv + " (_ BitVec 64))) (=> (bvult " + qv + " " + k + ") (not (= (select " + sFound.mem + " (bvadd " + rdi0 + " " + qv + ")) " + al + "))))");
    recordMemAccess(sFound, rdi0, "(bvadd " + k + " " + one64 + ")", "read");
    sFound.regs.set("rdi", bindBv(sFound, 64, "(bvadd " + rdi0 + " (bvadd " + k + " " + one64 + "))"));
    sFound.regs.set("rcx", bindBv(sFound, 64, "(bvsub " + rcx0 + " (bvadd " + k + " " + one64 + "))"));
    sFound.zf = "true";
    sFound.cf = "false";
    sFound.sf = "false";
    sFound.of = "false";

    // Branch 2: rcx > 0 and byte not found in [rdi0, rdi0 + rcx0)
    const sMiss = cloneState(s);
    const qv2 = "sc_" + String(sMiss.nextSym.n);
    sMiss.nextSym.n += 1;
    sMiss.path.push("(bvugt " + rcx0 + " " + zero64 + ")");
    sMiss.path.push("(forall ((" + qv2 + " (_ BitVec 64))) (=> (bvult " + qv2 + " " + rcx0 + ") (not (= (select " + sMiss.mem + " (bvadd " + rdi0 + " " + qv2 + ")) " + al + "))))");
    recordMemAccess(sMiss, rdi0, rcx0, "read");
    sMiss.regs.set("rdi", bindBv(sMiss, 64, "(bvadd " + rdi0 + " " + rcx0 + ")"));
    sMiss.regs.set("rcx", zero64);
    sMiss.zf = "false";
    sMiss.cf = freshUndefBool(sMiss);
    sMiss.sf = freshUndefBool(sMiss);
    sMiss.of = freshUndefBool(sMiss);

    return { ok: true, next: [sZero, sFound, sMiss] };
  }

  if (op === "kmovq" && ins.dstReg !== null && ins.srcReg !== null) {
    const dstIsK = ins.dstReg.startsWith("k");
    const srcIsK = ins.srcReg.startsWith("k");
    if (dstIsK && srcIsK) {
      s.kBits.set(ins.dstReg, getMaskBits(s, ins.srcReg).slice());
      const sr = s.kRange.get(ins.srcReg);
      if (sr !== undefined) s.kRange.set(ins.dstReg, sr);
      else s.kRange.delete(ins.dstReg);
      return { ok: true, next: [s] };
    }
    if (!dstIsK && srcIsK) {
      const bits = getMaskBits(s, ins.srcReg).slice();
      const sr = s.kRange.get(ins.srcReg);
      if (sr !== undefined) {
        // Exact equivalence: mask GPR == 0 iff every byte in the contiguous range != targetByte.
        // Stored as an SSA def on `maskSym` sharing `allZeroSym` so `test`/`bsf`/`kmovq` agree.
        const azSym = getRangeAllZeroSym(s, sr);
        const maskSym = "t_" + String(s.nextSym.n);
        s.nextSym.n += 1;
        const decl = "(declare-const " + maskSym + " (_ BitVec 64))";
        const def = "(= (= " + maskSym + " #x0000000000000000) " + azSym + ")";
        s.ssaDefs.push({ sym: maskSym, decl, def });
        chargeChars(s.termBudget, decl.length + def.length);
        s.gprBitLanes.set(maskSym, bits);
        s.gprRange.set(maskSym, sr);
        if (!writeReg(s, ins.dstReg, maskSym)) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled kmovq dst '${ins.dstReg}'` };
        }
        return { ok: true, next: [s] };
      }
      const packed = bindBv(s, 64, packBitsToBv64(bits));
      s.gprBitLanes.set(packed, bits);
      if (!writeReg(s, ins.dstReg, packed)) {
        return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled kmovq dst '${ins.dstReg}'` };
      }
      return { ok: true, next: [s] };
    }
    if (dstIsK && !srcIsK) {
      const srcVal = readReg(s, ins.srcReg);
      if (srcVal === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled kmovq src '${ins.srcReg}'` };
      const bitLanes = getGprBitLanes(s, srcVal, 64);
      if (bitLanes !== null) {
        const padded = bitLanes.length === 64 ? bitLanes.slice() : [...bitLanes, ...Array<string>(64 - bitLanes.length).fill("false")];
        s.kBits.set(ins.dstReg, padded);
      } else {
        const b = bindBv(s, 64, srcVal);
        const bits: string[] = [];
        for (let i = 0; i < 64; i++) bits.push("(= ((_ extract " + String(i) + " " + String(i) + ") " + b + ") #b1)");
        s.kBits.set(ins.dstReg, bits);
      }
      const sr = getGprRange(s, srcVal, 64);
      if (sr !== undefined && sr !== null) s.kRange.set(ins.dstReg, sr);
      else s.kRange.delete(ins.dstReg);
      return { ok: true, next: [s] };
    }
  }

  if (op === "korq" && ins.dstReg !== null && ins.srcReg !== null && ins.srcReg2 !== null) {
    const a = getMaskBits(s, ins.srcReg);
    const b = getMaskBits(s, ins.srcReg2);
    const out: string[] = [];
    for (let i = 0; i < 64; i++) out.push(bindBool(s, "(or " + (a[i] as string) + " " + (b[i] as string) + ")"));
    s.kBits.set(ins.dstReg, out);
    const merged = mergeContiguousRanges(s.kRange.get(ins.srcReg), s.kRange.get(ins.srcReg2));
    if (merged !== undefined) s.kRange.set(ins.dstReg, merged);
    else s.kRange.delete(ins.dstReg);
    return { ok: true, next: [s] };
  }

  if (op === "kortestq" && ins.dstReg !== null && ins.srcReg !== null) {
    const sr = ins.dstReg === ins.srcReg
      ? s.kRange.get(ins.dstReg)
      : mergeContiguousRanges(s.kRange.get(ins.dstReg), s.kRange.get(ins.srcReg));
    if (sr !== undefined) {
      s.zf = getRangeAllZeroSym(s, sr);
      s.cf = freshUndefBool(s);
      s.sf = "false";
      s.of = "false";
      return { ok: true, next: [s] };
    }
    const a = getMaskBits(s, ins.dstReg);
    const b = getMaskBits(s, ins.srcReg);
    const combined: string[] = [];
    for (let i = 0; i < 64; i++) {
      combined.push(ins.dstReg === ins.srcReg ? (a[i] as string) : "(or " + (a[i] as string) + " " + (b[i] as string) + ")");
    }
    s.zf = bindBool(s, allBitsFalseExpr(combined));
    s.cf = bindBool(s, "(and " + combined.join(" ") + ")");
    s.sf = "false";
    s.of = "false";
    return { ok: true, next: [s] };
  }

  const hasNonZeroOpmask = (di: DecodedInsn): boolean => {
    for (let i = 0; i < di.readsRegs.length; i++) {
      const rr = di.readsRegs[i] as string;
      if (rr.length === 2 && rr.charCodeAt(0) === 107 && rr.charCodeAt(1) >= 49 && rr.charCodeAt(1) <= 55) {
        return true;
      }
    }
    return false;
  };
  const hasEvexZeroing = (di: DecodedInsn): boolean =>
    rawBytes[di.offset] === 0x62 && ((rawBytes[di.offset + 3] ?? 0) & 0x80) !== 0;

  if (op.startsWith("v") && op !== "vpcmpeqb" && (hasNonZeroOpmask(ins) || hasEvexZeroing(ins))) {
    return {
      ok: false,
      code: "prove-unmodeled-insn",
      message: `masked ${op} at offset 0x${ins.offset.toString(16)} is unmodeled`,
    };
  }
  if (op === "vpcmpeqb" && hasEvexZeroing(ins)) {
    return {
      ok: false,
      code: "prove-unmodeled-insn",
      message: `zero-masked vpcmpeqb at offset 0x${ins.offset.toString(16)} is unmodeled`,
    };
  }

  if (op === "vpxord" && ins.dstReg !== null && ins.srcReg !== null) {
    const nLanes = vecRegWidthLanes(ins.dstReg);
    s.vecMemRange.delete(parseVecRegIndex(ins.dstReg));
    if (ins.srcReg2 !== null && ins.srcReg === ins.srcReg2) {
      const zeros: string[] = [];
      for (let i = 0; i < nLanes; i++) zeros.push("#x00");
      setVecLanes(s, ins.dstReg, zeros, true);
      return { ok: true, next: [s] };
    }
    const a = getVecLanes(s, ins.srcReg, nLanes);
    let b: string[];
    if (ins.srcReg2 !== null) b = getVecLanes(s, ins.srcReg2, nLanes);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpxord addr" };
      b = loadVecLanes(s, s.mem, addr, nLanes);
    } else {
      return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpxord operands" };
    }
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) out.push(bindBv(s, 8, "(bvxor " + (a[i] as string) + " " + (b[i] as string) + ")"));
    setVecLanes(s, ins.dstReg, out, true);
    return { ok: true, next: [s] };
  }

  if (op === "vmovdqu64" || op === "vmovdqu8") {
    if (ins.dstReg !== null && mem !== null) {
      const nLanes = vecRegWidthLanes(ins.dstReg);
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vmovdqu64 load addr" };
      setVecLanes(s, ins.dstReg, loadVecLanes(s, s.mem, addr, nLanes), true);
      const dstIdx = parseVecRegIndex(ins.dstReg);
      if (mem.base !== null && mem.index === null && !mem.ripRelative) {
        s.vecMemRange.set(dstIdx, { mem: s.mem, baseReg: s.regs.get(mem.base) as string, disp: mem.disp, width: nLanes, laneWidth: nLanes, op: "raw" });
      } else {
        s.vecMemRange.delete(dstIdx);
      }
      return { ok: true, next: [s] };
    }
    if (ins.dstReg !== null && ins.srcReg !== null) {
      const nLanes = vecRegWidthLanes(ins.dstReg);
      const srcRange = s.vecMemRange.get(parseVecRegIndex(ins.srcReg));
      setVecLanes(s, ins.dstReg, getVecLanes(s, ins.srcReg, nLanes), true);
      if (srcRange !== undefined && srcRange.laneWidth === nLanes) s.vecMemRange.set(parseVecRegIndex(ins.dstReg), srcRange);
      return { ok: true, next: [s] };
    }
    if (ins.dstReg === null && ins.srcReg !== null && mem !== null) {
      const nLanes = vecRegWidthLanes(ins.srcReg);
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vmovdqu64 store addr" };
      const baseAddr = bindBv(s, 64, addr);
      recordMemAccess(s, baseAddr, bv64Int(nLanes), "write");
      const lanes = getVecLanes(s, ins.srcReg, nLanes);
      let mCur = s.mem;
      for (let i = 0; i < nLanes; i++) {
        const a = i === 0 ? baseAddr : "(bvadd " + baseAddr + " " + bv64Int(i) + ")";
        mCur = "(store " + mCur + " " + a + " " + (lanes[i] as string) + ")";
      }
      s.mem = bindMem(s, mCur);
      return { ok: true, next: [s] };
    }
    return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vmovdqu64" };
  }

  if (op === "vpminub" && ins.dstReg !== null && ins.srcReg !== null) {
    const nLanes = vecRegWidthLanes(ins.dstReg);
    const a = getVecLanes(s, ins.srcReg, nLanes);
    const aRange = s.vecMemRange.get(parseVecRegIndex(ins.srcReg));
    let bRange: VecMemRange | undefined = undefined;
    let b: string[];
    if (ins.srcReg2 !== null) {
      b = getVecLanes(s, ins.srcReg2, nLanes);
      bRange = s.vecMemRange.get(parseVecRegIndex(ins.srcReg2));
    } else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpminub addr" };
      b = loadVecLanes(s, s.mem, addr, nLanes);
      if (mem.base !== null && mem.index === null && !mem.ripRelative) {
        bRange = { mem: s.mem, baseReg: s.regs.get(mem.base) as string, disp: mem.disp, width: nLanes, laneWidth: nLanes, op: "raw" };
      }
    } else {
      return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpminub operands" };
    }
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const ai = a[i] as string;
      const bi = b[i] as string;
      out.push(bindBv(s, 8, "(ite (bvult " + ai + " " + bi + ") " + ai + " " + bi + ")"));
    }
    setVecLanes(s, ins.dstReg, out, true);
    const dstIdx = parseVecRegIndex(ins.dstReg);
    if (
      aRange !== undefined &&
      bRange !== undefined &&
      (aRange.op === "raw" || aRange.op === "min") &&
      (bRange.op === "raw" || bRange.op === "min") &&
      aRange.laneWidth === nLanes &&
      bRange.laneWidth === nLanes &&
      aRange.mem === bRange.mem &&
      aRange.baseReg === bRange.baseReg &&
      aRange.disp + aRange.width === bRange.disp
    ) {
      s.vecMemRange.set(dstIdx, { mem: aRange.mem, baseReg: aRange.baseReg, disp: aRange.disp, width: aRange.width + bRange.width, laneWidth: nLanes, op: "min" });
    } else {
      s.vecMemRange.delete(dstIdx);
    }
    return { ok: true, next: [s] };
  }

  if (op === "vpcmpeqb" && ins.dstReg !== null && ins.srcReg !== null && ins.dstReg.startsWith("k")) {
    const nLanes = vecRegWidthLanes(ins.srcReg);
    const a = getVecLanes(s, ins.srcReg, nLanes);
    const aSplat = uniformSplatByte(a);
    const aRange = s.vecMemRange.get(parseVecRegIndex(ins.srcReg));
    let b: string[];
    let bSplat: string | null = null;
    let bRange: VecMemRange | undefined = undefined;
    let bAddr: string | null = null;
    if (ins.srcReg2 !== null) {
      b = getVecLanes(s, ins.srcReg2, nLanes);
      bSplat = uniformSplatByte(b);
      bRange = s.vecMemRange.get(parseVecRegIndex(ins.srcReg2));
    } else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpcmpeqb addr" };
      bAddr = bindBv(s, 64, addr);
      b = loadVecLanes(s, s.mem, bAddr, nLanes);
    } else {
      return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpcmpeqb operands" };
    }
    let opmask: string[] | null = null;
    let opmaskReg: string | null = null;
    for (let i = 0; i < ins.readsRegs.length; i++) {
      const rr = ins.readsRegs[i] as string;
      if (rr.startsWith("k") && rr !== "k0") {
        opmask = getMaskBits(s, rr);
        opmaskReg = rr;
        break;
      }
    }
    const out: string[] = [];
    for (let i = 0; i < 64; i++) {
      if (i < nLanes) {
        const eq = "(= " + (a[i] as string) + " " + (b[i] as string) + ")";
        out.push(opmask !== null ? bindBool(s, "(and " + (opmask[i] as string) + " " + eq + ")") : bindBool(s, eq));
      } else {
        out.push("false");
      }
    }
    const prevMaskRange = opmaskReg !== null ? s.kRange.get(opmaskReg) : undefined;
    s.kBits.set(ins.dstReg, out);
    // Attach exact MaskRangeSummary for unmasked 1-byte, masked 2-byte (`vpcmpeqb k1{k1}, ...`), and min-to-zero comparisons.
    const bBase = mem !== null ? calcMemBaseNoDisp(s, mem) : null;
    if (opmask === null && aSplat !== null && bAddr !== null) {
      const mr: MaskRangeSummary = {
        mem: s.mem,
        addr: bAddr,
        width: nLanes,
        maskBits: nLanes,
        laneExact: true,
        targetByte: aSplat,
      };
      if (bBase !== null && mem !== null) {
        mr.baseExpr = bBase;
        mr.disp = mem.disp;
      }
      s.kRange.set(ins.dstReg, mr);
    } else if (
      opmask !== null &&
      prevMaskRange !== undefined &&
      prevMaskRange.laneExact &&
      prevMaskRange.addr2 === undefined &&
      prevMaskRange.width === nLanes &&
      prevMaskRange.maskBits === nLanes &&
      prevMaskRange.mem === s.mem &&
      aSplat !== null &&
      bAddr !== null
    ) {
      const mr: MaskRangeSummary = {
        mem: prevMaskRange.mem,
        addr: prevMaskRange.addr,
        width: prevMaskRange.width,
        maskBits: nLanes,
        laneExact: true,
        targetByte: prevMaskRange.targetByte,
        addr2: bAddr,
        targetByte2: aSplat,
      };
      if (prevMaskRange.baseExpr !== undefined) mr.baseExpr = prevMaskRange.baseExpr;
      if (prevMaskRange.disp !== undefined) mr.disp = prevMaskRange.disp;
      if (prevMaskRange.orMask !== undefined) mr.orMask = prevMaskRange.orMask;
      if (bBase !== null && mem !== null) {
        mr.baseExpr2 = bBase;
        mr.disp2 = mem.disp;
      }
      s.kRange.set(ins.dstReg, mr);
    } else if (opmask === null && bSplat === "#x00" && aRange !== undefined && (aRange.op === "raw" || aRange.op === "min") && aRange.laneWidth === nLanes) {
      const rAddr = aRange.addrExpr ?? (aRange.disp === 0 ? aRange.baseReg : "(bvadd " + aRange.baseReg + " " + bv64Int(aRange.disp) + ")");
      s.kRange.set(ins.dstReg, { mem: aRange.mem, addr: rAddr, width: aRange.width, maskBits: nLanes, laneExact: aRange.op === "raw" && aRange.width === nLanes, targetByte: "#x00" });
    } else if (opmask === null && aSplat === "#x00" && bRange !== undefined && (bRange.op === "raw" || bRange.op === "min") && bRange.laneWidth === nLanes) {
      const rAddr = bRange.addrExpr ?? (bRange.disp === 0 ? bRange.baseReg : "(bvadd " + bRange.baseReg + " " + bv64Int(bRange.disp) + ")");
      s.kRange.set(ins.dstReg, { mem: bRange.mem, addr: rAddr, width: bRange.width, maskBits: nLanes, laneExact: bRange.op === "raw" && bRange.width === nLanes, targetByte: "#x00" });
    } else {
      s.kRange.delete(ins.dstReg);
    }
    return { ok: true, next: [s] };
  }

  // SSE2 / legacy 128-bit vector instructions (`find_lf_sse2`, `zstd_wildcopy_overlap`, `count_lf_sse2`)
  if ((op === "movd" || op === "vmovd") && ins.dstReg !== null) {
    const dstVec = parseVecRegIndex(ins.dstReg);
    const srcVec = ins.srcReg !== null ? parseVecRegIndex(ins.srcReg) : -1;
    if (dstVec >= 0 && ins.srcReg !== null && srcVec < 0) {
      const srcVal = readReg(s, ins.srcReg);
      if (srcVal === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} src` };
      // VEX.W picks the 64-bit form (`vmovq`), whose source is a 64-bit GPR: the whole source
      // moves into the low qword and the rest of the destination is zero. Copying four bytes
      // would drop the upper half.
      const srcInfo = lookupSubReg(ins.srcReg);
      const wide = w === 64 || (srcInfo !== null && srcInfo.part === "full64");
      const lanes: string[] = wide ? extractBytes8(s, srcVal) : extractBytes4(s, srcVal);
      while (lanes.length < 16) lanes.push("#x00");
      setVecLanes(s, ins.dstReg, lanes, op === "vmovd");
      s.vecMemRange.delete(dstVec);
      s.vecCmpBits.delete(dstVec);
      s.vecCmpRange.delete(dstVec);
      return { ok: true, next: [s] };
    }
    if (dstVec < 0 && ins.srcReg !== null && srcVec >= 0) {
      if (w === 64) {
        const q0 = getVecQwords(s, ins.srcReg, 1)[0] as string;
        if (!writeReg(s, ins.dstReg, q0)) {
          return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} dst` };
        }
        return { ok: true, next: [s] };
      }
      const lanes = getVecLanes(s, ins.srcReg, 4);
      let out = lanes[3] as string;
      for (let i = 2; i >= 0; i--) out = "(concat " + out + " " + (lanes[i] as string) + ")";
      if (!writeReg(s, ins.dstReg, bindBv(s, 32, out))) {
        return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} dst` };
      }
      return { ok: true, next: [s] };
    }
    return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} at 0x${ins.offset.toString(16)}` };
  }

  if (op === "movq") {
    if (ins.dstReg !== null && parseVecRegIndex(ins.dstReg) >= 0) {
      const dstIdx = parseVecRegIndex(ins.dstReg);
      let lo8: string[];
      if (mem !== null) {
        const addr = calcAddr(s, mem);
        if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled movq load addr" };
        lo8 = loadVecLanes(s, s.mem, addr, 8);
      } else if (ins.srcReg !== null && parseVecRegIndex(ins.srcReg) >= 0) {
        lo8 = getVecLanes(s, ins.srcReg, 8);
      } else if (ins.srcReg !== null) {
        const v64 = readReg(s, ins.srcReg);
        if (v64 === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled movq src" };
        const b = bindBv(s, 64, v64);
        lo8 = [];
        for (let i = 0; i < 8; i++) lo8.push(bindBv(s, 8, "((_ extract " + String(i * 8 + 7) + " " + String(i * 8) + ") " + b + ")"));
      } else {
        return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled movq" };
      }
      const lanes = [...lo8, "#x00", "#x00", "#x00", "#x00", "#x00", "#x00", "#x00", "#x00"];
      setVecLanes(s, ins.dstReg, lanes, false);
      s.vecMemRange.delete(dstIdx);
      s.vecCmpBits.delete(dstIdx);
      s.vecCmpRange.delete(dstIdx);
      return { ok: true, next: [s] };
    }
    if (ins.dstReg !== null && ins.srcReg !== null && parseVecRegIndex(ins.srcReg) >= 0) {
      const q0 = getVecQwords(s, ins.srcReg, 1)[0] as string;
      if (!writeReg(s, ins.dstReg, q0)) {
        return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled movq dst '${ins.dstReg}'` };
      }
      return { ok: true, next: [s] };
    }
    return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled movq at 0x${ins.offset.toString(16)}` };
  }

  if (op === "movdqu") {
    if (ins.dstReg !== null && mem !== null) {
      const dstIdx = parseVecRegIndex(ins.dstReg);
      const addr = calcAddr(s, mem);
      if (addr === null || dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled movdqu load" };
      setVecLanes(s, ins.dstReg, loadVecLanes(s, s.mem, addr, 16), false);
      if (mem.base !== null && mem.index === null && !mem.ripRelative) {
        s.vecMemRange.set(dstIdx, { mem: s.mem, baseReg: s.regs.get(mem.base) as string, disp: mem.disp, width: 16, laneWidth: 16, op: "raw" });
      } else {
        s.vecMemRange.delete(dstIdx);
      }
      s.vecCmpBits.delete(dstIdx);
      s.vecCmpRange.delete(dstIdx);
      return { ok: true, next: [s] };
    }
    if (ins.dstReg === null && ins.srcReg !== null && mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null || parseVecRegIndex(ins.srcReg) < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled movdqu store" };
      const baseAddr = bindBv(s, 64, addr);
      recordMemAccess(s, baseAddr, bv64Int(16), "write");
      const lanes = getVecLanes(s, ins.srcReg, 16);
      let mCur = s.mem;
      for (let i = 0; i < 16; i++) {
        const a = i === 0 ? baseAddr : "(bvadd " + baseAddr + " " + bv64Int(i) + ")";
        mCur = "(store " + mCur + " " + a + " " + (lanes[i] as string) + ")";
      }
      s.mem = bindMem(s, mCur);
      return { ok: true, next: [s] };
    }
    if (ins.dstReg !== null && ins.srcReg !== null) {
      const dstIdx = parseVecRegIndex(ins.dstReg);
      const srcIdx = parseVecRegIndex(ins.srcReg);
      if (dstIdx < 0 || srcIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled movdqu regs" };
      setVecLanes(s, ins.dstReg, getVecLanes(s, ins.srcReg, 16), false);
      s.vecMemRange.delete(dstIdx);
      s.vecCmpBits.delete(dstIdx);
      s.vecCmpRange.delete(dstIdx);
      return { ok: true, next: [s] };
    }
    return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled movdqu" };
  }

  if (op === "pxor" && ins.dstReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pxor" };
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    if (ins.srcReg !== null && ins.srcReg === ins.dstReg) {
      const zeros: string[] = [];
      for (let i = 0; i < 16; i++) zeros.push("#x00");
      setVecLanes(s, ins.dstReg, zeros, false);
      s.vecQwords.set(dstIdx, ["#x0000000000000000", "#x0000000000000000"]);
      return { ok: true, next: [s] };
    }
    const a = getVecLanes(s, ins.dstReg, 16);
    let b: string[];
    if (ins.srcReg !== null) b = getVecLanes(s, ins.srcReg, 16);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pxor mem" };
      b = loadVecLanes(s, s.mem, addr, 16);
    } else return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pxor" };
    const out: string[] = [];
    for (let i = 0; i < 16; i++) out.push(bindBv(s, 8, "(bvxor " + (a[i] as string) + " " + (b[i] as string) + ")"));
    setVecLanes(s, ins.dstReg, out, false);
    return { ok: true, next: [s] };
  }

  if (op === "pshufd" && ins.dstReg !== null && ins.immediate !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pshufd" };
    let srcLanes: string[];
    if (ins.srcReg !== null) srcLanes = getVecLanes(s, ins.srcReg, 16);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pshufd mem" };
      srcLanes = loadVecLanes(s, s.mem, addr, 16);
    } else return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pshufd" };
    const imm = ins.immediate & 0xff;
    const out: string[] = [];
    for (let d = 0; d < 4; d++) {
      const sel = (imm >> (d * 2)) & 3;
      for (let b = 0; b < 4; b++) out.push(srcLanes[sel * 4 + b] as string);
    }
    setVecLanes(s, ins.dstReg, out, false);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    return { ok: true, next: [s] };
  }

  if (op === "punpcklqdq" && ins.dstReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled punpcklqdq" };
    const a = getVecLanes(s, ins.dstReg, 8);
    let b: string[];
    if (ins.srcReg !== null) b = getVecLanes(s, ins.srcReg, 8);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled punpcklqdq mem" };
      b = loadVecLanes(s, s.mem, addr, 8);
    } else return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled punpcklqdq" };
    setVecLanes(s, ins.dstReg, [...a, ...b], false);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    return { ok: true, next: [s] };
  }

  if (op === "pcmpeqb" && ins.dstReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pcmpeqb" };
    const a = getVecLanes(s, ins.dstReg, 16);
    const aRange = s.vecMemRange.get(dstIdx);
    const aSplat = uniformSplatByte(a);
    let b: string[];
    let bRange: VecMemRange | undefined = undefined;
    let bSplat: string | null = null;
    if (ins.srcReg !== null) {
      b = getVecLanes(s, ins.srcReg, 16);
      bRange = s.vecMemRange.get(parseVecRegIndex(ins.srcReg));
      bSplat = uniformSplatByte(b);
    } else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pcmpeqb mem" };
      b = loadVecLanes(s, s.mem, addr, 16);
      if (mem.base !== null && mem.index === null && !mem.ripRelative) {
        bRange = { mem: s.mem, baseReg: s.regs.get(mem.base) as string, disp: mem.disp, width: 16, laneWidth: 16, op: "raw" };
      }
    } else return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pcmpeqb" };
    const cmpBits: string[] = [];
    const outLanes: string[] = [];
    for (let i = 0; i < 16; i++) {
      const eq = bindBool(s, "(= " + (a[i] as string) + " " + (b[i] as string) + ")");
      cmpBits.push(eq);
      outLanes.push(bindBv(s, 8, "(ite " + eq + " #xff #x00)"));
    }
    setVecLanes(s, ins.dstReg, outLanes, false);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.set(dstIdx, cmpBits);
    if (aRange !== undefined && aRange.op === "raw" && aRange.width === 16 && aRange.laneWidth === 16 && bSplat !== null) {
      const rAddr = aRange.disp === 0 ? aRange.baseReg : "(bvadd " + aRange.baseReg + " " + bv64Int(aRange.disp) + ")";
      setVecCmpRange(s, dstIdx, 16, { mem: aRange.mem, addr: rAddr, width: 16, maskBits: 16, laneExact: true, targetByte: bSplat });
    } else if (bRange !== undefined && bRange.op === "raw" && bRange.width === 16 && bRange.laneWidth === 16 && aSplat !== null) {
      const rAddr = bRange.disp === 0 ? bRange.baseReg : "(bvadd " + bRange.baseReg + " " + bv64Int(bRange.disp) + ")";
      setVecCmpRange(s, dstIdx, 16, { mem: bRange.mem, addr: rAddr, width: 16, maskBits: 16, laneExact: true, targetByte: aSplat });
    } else {
      s.vecCmpRange.delete(dstIdx);
    }
    return { ok: true, next: [s] };
  }

  if (op === "pmovmskb" && ins.dstReg !== null && ins.srcReg !== null) {
    const srcIdx = parseVecRegIndex(ins.srcReg);
    if (srcIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pmovmskb" };
    const sr = getVecCmpRange(s, srcIdx, 16);
    const cmpBits = s.vecCmpBits.get(srcIdx);
    let bits16: string[];
    if (cmpBits !== undefined && cmpBits.length === 16) {
      bits16 = cmpBits.slice();
    } else {
      const lanes = getVecLanes(s, ins.srcReg, 16);
      bits16 = [];
      for (let i = 0; i < 16; i++) {
        bits16.push(bindBool(s, "(= ((_ extract 7 7) " + (lanes[i] as string) + ") #b1)"));
      }
    }
    if (sr !== undefined) {
      const azSym = getRangeAllZeroSym(s, sr);
      const maskSym = "t_" + String(s.nextSym.n);
      s.nextSym.n += 1;
      const decl = "(declare-const " + maskSym + " (_ BitVec 32))";
      const def = "(= (= " + maskSym + " #x00000000) " + azSym + ")";
      s.ssaDefs.push({ sym: maskSym, decl, def });
      chargeChars(s.termBudget, decl.length + def.length);
      s.gprBitLanes.set(maskSym, bits16);
      s.gprRange.set(maskSym, sr);
      if (!writeReg(s, ins.dstReg, maskSym)) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pmovmskb dst" };
      return { ok: true, next: [s] };
    }
    let packed = "#x0000";
    for (let i = 15; i >= 0; i--) {
      packed = "(concat " + packed + " (ite " + (bits16[i] as string) + " #b1 #b0))";
    }
    const sym = bindBv(s, 32, packed);
    s.gprBitLanes.set(sym, bits16);
    if (!writeReg(s, ins.dstReg, sym)) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled pmovmskb dst" };
    return { ok: true, next: [s] };
  }

  // Unsigned division `div src` (`rdx:rax / src` -> `rax = quot, rdx = rem`, with non-zero divisor + no-overflow safety obligations)
  if (op === "div") {
    let divRaw: string | null = null;
    if (ins.srcReg !== null) divRaw = readReg(s, ins.srcReg);
    else if (ins.dstReg !== null) divRaw = readReg(s, ins.dstReg);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled div mem" };
      divRaw = loadMemBound(s, s.mem, addr, mem.width);
    }
    if (divRaw === null || (w !== 32 && w !== 64)) {
      return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled div at 0x${ins.offset.toString(16)}` };
    }
    const d = bindBv(s, w, divRaw);
    const lo = bindBv(s, w, readReg(s, w === 64 ? "rax" : "eax") as string);
    const hi = bindBv(s, w, readReg(s, w === 64 ? "rdx" : "edx") as string);
    const zeroW = bvLit(0, w);
    // Safety: divisor != 0 AND high dividend < divisor (exact Intel SDM #DE condition: quotient fits in w bits)
    s.safetyObligations.push("(not (= " + d + " " + zeroW + "))");
    s.safetyObligations.push("(bvult " + hi + " " + d + ")");
    // Fast path when `hi` is syntactically known zero (e.g. `xor edx, edx; div rcx`) -> pure w-bit division!
    const hiKnownZero = hi === zeroW || hi === "((_ extract 31 0) #x0000000000000000)" || s.ssaDefs.some((sd) => sd.sym === hi && (sd.def === "(= " + hi + " " + zeroW + ")" || sd.def === "(= " + hi + " ((_ zero_extend 32) #x00000000))" || sd.def === "(= " + hi + " ((_ extract 31 0) #x0000000000000000))"));
    let q: string;
    let r: string;
    if (hiKnownZero) {
      // Exact Euclidean division characterization when dividing 64-bit `lo` by constant `255` (`0xff`):
      // `lo == (q << 8) - q + r && r < 255 && q <= floor((2^64-1)/255)` uniquely determines `(q, r)`
      // without bit-blasting a 64x64 hardware divider in Z3 (1000x faster, 100% exact).
      const dIs255 = w === 64 && (d === "#x00000000000000ff" || s.ssaDefs.some((sd) => sd.sym === d && (sd.def === "(= " + d + " #x00000000000000ff)" || sd.def === "(= " + d + " ((_ zero_extend 32) #x000000ff))")));
      if (dIs255) {
        q = freshUndefBv(s, 64);
        r = freshUndefBv(s, 64);
        const qMul255 = "(bvsub (bvshl " + q + " #x0000000000000008) " + q + ")";
        s.path.push("(bvule " + q + " #x0101010101010101)");
        s.path.push("(bvult " + r + " #x00000000000000ff)");
        s.path.push("(bvuge (bvadd " + qMul255 + " " + r + ") " + qMul255 + ")");
        s.path.push("(= " + lo + " (bvadd " + qMul255 + " " + r + "))");
      } else {
        q = bindBv(s, w, "(bvudiv " + lo + " " + d + ")");
        r = bindBv(s, w, "(bvurem " + lo + " " + d + ")");
      }
    } else {
      const num2w = "(concat " + hi + " " + lo + ")";
      const den2w = "((_ zero_extend " + String(w) + ") " + d + ")";
      q = bindBv(s, w, "((_ extract " + String(w - 1) + " 0) (bvudiv " + num2w + " " + den2w + "))");
      r = bindBv(s, w, "((_ extract " + String(w - 1) + " 0) (bvurem " + num2w + " " + den2w + "))");
    }
    writeReg(s, w === 64 ? "rax" : "eax", q);
    writeReg(s, w === 64 ? "rdx" : "edx", r);
    // Intel SDM: all status flags (CF, OF, SF, ZF, AF, PF) are undefined after DIV
    s.cf = freshUndefBool(s);
    s.zf = freshUndefBool(s);
    s.sf = freshUndefBool(s);
    s.of = freshUndefBool(s);
    return { ok: true, next: [s] };
  }

  // SSE2 / AVX2 horizontal reductions & VEX 256-bit byte-vector arithmetic (`count_lf_sse2`, `count_lf_avx2`)
  if (op === "vzeroupper") {
    // Intel SDM VZEROUPPER: write real zero terms directly into bits [511:128] (byte lanes 16..63,
    // qwords 2..7) of ymm0..ymm15 / zmm0..zmm15 with no separate zeroed-upper side cache,
    // preserving low 128-bit lanes [127:0] and leaving zmm16..zmm31 unchanged.
    for (let idx = 0; idx < 16; idx++) {
      s.vecMemRange.delete(idx);
      s.vecCmpBits.delete(idx);
      s.vecCmpRange.delete(idx);
      s.vecLutPtr.delete(idx);
      const low16 = getVecLanes(s, "xmm" + String(idx), 16);
      const nextLanes: string[] = [];
      for (let l = 0; l < 16; l++) nextLanes.push(low16[l] as string);
      for (let l = 16; l < 64; l++) nextLanes.push("#x00");
      s.vecLanes.set(idx, nextLanes);
      const curQw = s.vecQwords.get(idx);
      if (curQw !== undefined) {
        const nextQw: string[] = [];
        for (let q = 0; q < 2; q++) {
          nextQw.push(q < curQw.length ? (curQw[q] as string) : freshUndefBv(s, 64));
        }
        for (let q = 2; q < 8; q++) nextQw.push("#x0000000000000000");
        s.vecQwords.set(idx, nextQw);
      }
    }
    return { ok: true, next: [s] };
  }

  if (op === "vpxor" && ins.dstReg !== null && ins.srcReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const nLanes = vecRegWidthLanes(ins.dstReg);
    const nQ = nLanes / 8;
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpxor" };
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    if (ins.srcReg2 !== null && ins.srcReg === ins.srcReg2) {
      const zeros: string[] = [];
      for (let i = 0; i < nLanes; i++) zeros.push("#x00");
      setVecLanes(s, ins.dstReg, zeros, true);
      const zq: string[] = [];
      for (let i = 0; i < nQ; i++) zq.push("#x0000000000000000");
      s.vecQwords.set(dstIdx, zq);
      return { ok: true, next: [s] };
    }
    const a = getVecLanes(s, ins.srcReg, nLanes);
    let b: string[];
    if (ins.srcReg2 !== null) b = getVecLanes(s, ins.srcReg2, nLanes);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpxor mem" };
      b = loadVecLanes(s, s.mem, addr, nLanes);
    } else return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpxor" };
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) out.push(bindBv(s, 8, "(bvxor " + (a[i] as string) + " " + (b[i] as string) + ")"));
    setVecLanes(s, ins.dstReg, out, true);
    return { ok: true, next: [s] };
  }

  if (op === "vpbroadcastb" && ins.dstReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const nLanes = vecRegWidthLanes(ins.dstReg);
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpbroadcastb" };
    let b0: string;
    if (ins.srcReg !== null && parseVecRegIndex(ins.srcReg) >= 0) {
      b0 = getVecLanes(s, ins.srcReg, 1)[0] as string;
    } else if (ins.srcReg !== null) {
      const r = readReg(s, ins.srcReg);
      if (r === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpbroadcastb gpr" };
      b0 = bindBv(s, 8, "((_ extract 7 0) " + r + ")");
    } else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpbroadcastb mem" };
      b0 = bindBv(s, 8, loadMemChecked(s, addr, 1));
    } else return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpbroadcastb" };
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) out.push(b0);
    setVecLanes(s, ins.dstReg, out, true);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    return { ok: true, next: [s] };
  }

  // VEX 128/256-bit `vpcmpeqb ymm/xmm, ymm/xmm, ymm/xmm/m`
  if (op === "vpcmpeqb" && ins.dstReg !== null && ins.srcReg !== null && parseVecRegIndex(ins.dstReg) >= 0) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const nLanes = vecRegWidthLanes(ins.dstReg);
    const a = getVecLanes(s, ins.srcReg, nLanes);
    const aSplat = uniformSplatByte(a);
    const aRange = s.vecMemRange.get(parseVecRegIndex(ins.srcReg));
    let b: string[];
    let bSplat: string | null = null;
    let bRange: VecMemRange | undefined = undefined;
    if (ins.srcReg2 !== null) {
      b = getVecLanes(s, ins.srcReg2, nLanes);
      bSplat = uniformSplatByte(b);
      bRange = s.vecMemRange.get(parseVecRegIndex(ins.srcReg2));
    } else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpcmpeqb mem" };
      const bAddr = bindBv(s, 64, addr);
      b = loadVecLanes(s, s.mem, bAddr, nLanes);
      const bBase = calcMemBaseNoDisp(s, mem);
      if (bBase !== null) {
        bRange = { mem: s.mem, baseReg: bBase, disp: mem.disp, width: nLanes, laneWidth: nLanes, op: "raw", addrExpr: bAddr };
      }
    } else return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpcmpeqb" };
    const cmpBits: string[] = [];
    const outLanes: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const eq = bindBool(s, "(= " + (a[i] as string) + " " + (b[i] as string) + ")");
      cmpBits.push(eq);
      outLanes.push(bindBv(s, 8, "(ite " + eq + " #xff #x00)"));
    }
    setVecLanes(s, ins.dstReg, outLanes, true);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.set(dstIdx, cmpBits);
    if (bRange !== undefined && (bRange.op === "raw" || (bRange.op === "or" && bRange.orMask !== undefined)) && bRange.width === nLanes && bRange.laneWidth === nLanes && aSplat !== null) {
      const rAddr = bRange.addrExpr ?? (bRange.disp === 0 ? bRange.baseReg : "(bvadd " + bRange.baseReg + " " + bv64Int(bRange.disp) + ")");
      setVecCmpRange(s, dstIdx, nLanes, {
        mem: bRange.mem,
        addr: rAddr,
        baseExpr: bRange.baseReg,
        disp: bRange.disp,
        width: nLanes,
        maskBits: nLanes,
        laneExact: true,
        targetByte: aSplat,
        ...(bRange.orMask !== undefined ? { orMask: bRange.orMask } : {}),
      });
    } else if (aRange !== undefined && (aRange.op === "raw" || (aRange.op === "or" && aRange.orMask !== undefined)) && aRange.width === nLanes && aRange.laneWidth === nLanes && bSplat !== null) {
      const rAddr = aRange.addrExpr ?? (aRange.disp === 0 ? aRange.baseReg : "(bvadd " + aRange.baseReg + " " + bv64Int(aRange.disp) + ")");
      setVecCmpRange(s, dstIdx, nLanes, {
        mem: aRange.mem,
        addr: rAddr,
        baseExpr: aRange.baseReg,
        disp: aRange.disp,
        width: nLanes,
        maskBits: nLanes,
        laneExact: true,
        targetByte: bSplat,
        ...(aRange.orMask !== undefined ? { orMask: aRange.orMask } : {}),
      });
    } else {
      s.vecCmpRange.delete(dstIdx);
    }
    return { ok: true, next: [s] };
  }

  if ((op === "vpaddb" || op === "vpsubb") && ins.dstReg !== null && ins.srcReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const nLanes = vecRegWidthLanes(ins.dstReg);
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const a = getVecLanes(s, ins.srcReg, nLanes);
    let b: string[];
    if (ins.srcReg2 !== null) b = getVecLanes(s, ins.srcReg2, nLanes);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} mem` };
      b = loadVecLanes(s, s.mem, addr, nLanes);
    } else return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const bvOp = op === "vpaddb" ? "bvadd" : "bvsub";
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      out.push(bindBv(s, 8, "(" + bvOp + " " + (a[i] as string) + " " + (b[i] as string) + ")"));
    }
    setVecLanes(s, ins.dstReg, out, true);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    return { ok: true, next: [s] };
  }

  if ((op === "psadbw" || op === "vpsadbw") && ins.dstReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const nLanes = vecRegWidthLanes(ins.dstReg);
    const nQ = nLanes / 8;
    const isVex = op === "vpsadbw";
    const aReg = isVex ? ins.srcReg : ins.dstReg;
    const bReg = isVex ? ins.srcReg2 : ins.srcReg;
    if (dstIdx < 0 || aReg === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const a = getVecLanes(s, aReg, nLanes);
    let b: string[];
    if (bReg !== null) b = getVecLanes(s, bReg, nLanes);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} mem` };
      b = loadVecLanes(s, s.mem, addr, nLanes);
    } else return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const qws: string[] = [];
    for (let q = 0; q < nQ; q++) {
      let acc = "#x0000000000000000";
      for (let k = 0; k < 8; k++) {
        const ai = a[q * 8 + k] as string;
        const bi = b[q * 8 + k] as string;
        let diff64: string;
        if (bi === "#x00") {
          diff64 = "((_ zero_extend 56) " + ai + ")";
        } else if (ai === "#x00") {
          diff64 = "((_ zero_extend 56) " + bi + ")";
        } else {
          const d8 = "(ite (bvuge " + ai + " " + bi + ") (bvsub " + ai + " " + bi + ") (bvsub " + bi + " " + ai + "))";
          diff64 = "((_ zero_extend 56) " + d8 + ")";
        }
        acc = k === 0 ? diff64 : "(bvadd " + acc + " " + diff64 + ")";
      }
      qws.push(bindBv(s, 64, acc));
    }
    setVecQwords(s, ins.dstReg, qws, isVex);
    return { ok: true, next: [s] };
  }

  if ((op === "paddq" || op === "vpaddq") && ins.dstReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const nQ = vecRegWidthLanes(ins.dstReg) / 8;
    const isVex = op === "vpaddq";
    const aReg = isVex ? ins.srcReg : ins.dstReg;
    const bReg = isVex ? ins.srcReg2 : ins.srcReg;
    if (dstIdx < 0 || aReg === null || bReg === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const aq = getVecQwords(s, aReg, nQ);
    const bq = getVecQwords(s, bReg, nQ);
    const out: string[] = [];
    for (let q = 0; q < nQ; q++) {
      out.push(bindBv(s, 64, "(bvadd " + (aq[q] as string) + " " + (bq[q] as string) + ")"));
    }
    setVecQwords(s, ins.dstReg, out, isVex);
    return { ok: true, next: [s] };
  }

  if ((op === "psrldq" || op === "vpsrldq") && ins.dstReg !== null && ins.immediate !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const isVex = op === "vpsrldq";
    const srcReg = isVex ? (ins.srcReg ?? ins.dstReg) : ins.dstReg;
    const nLanes = vecRegWidthLanes(ins.dstReg);
    const shift = ins.immediate & 0xff;
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    if (shift === 8) {
      const nQ = nLanes / 8;
      const sq = getVecQwords(s, srcReg, nQ);
      const out: string[] = [];
      for (let q = 0; q < nQ; q += 2) {
        out.push(sq[q + 1] as string);
        out.push("#x0000000000000000");
      }
      setVecQwords(s, ins.dstReg, out, isVex);
      return { ok: true, next: [s] };
    }
    const sl = getVecLanes(s, srcReg, nLanes);
    const out: string[] = [];
    for (let blk = 0; blk < nLanes; blk += 16) {
      for (let k = 0; k < 16; k++) {
        out.push(k + shift < 16 ? (sl[blk + k + shift] as string) : "#x00");
      }
    }
    setVecLanes(s, ins.dstReg, out, isVex);
    return { ok: true, next: [s] };
  }

  if (op === "vextracti128" && ins.dstReg !== null && ins.srcReg !== null && ins.immediate !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const srcIdx = parseVecRegIndex(ins.srcReg);
    if (dstIdx < 0 || srcIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vextracti128" };
    const hi = (ins.immediate & 1) !== 0;
    if (s.vecQwords.has(srcIdx)) {
      const sq = getVecQwords(s, ins.srcReg, 4);
      setVecQwords(s, ins.dstReg, hi ? [sq[2] as string, sq[3] as string] : [sq[0] as string, sq[1] as string], true);
    } else {
      const sl = getVecLanes(s, ins.srcReg, 32);
      setVecLanes(s, ins.dstReg, hi ? sl.slice(16, 32) : sl.slice(0, 16), true);
    }
    return { ok: true, next: [s] };
  }

  // AVX2 / AVX-512 bitwise (`vpor`, `vpand`, `vpord`, `vpandd`), shift (`vpsrlw`), shuffle (`vpshufb`),
  // mask extract (`vpmovmskb`), and EVEX compare (`vpcmpb`) for prefilters (`single_lit_icase_prefilter_avx2`, `slim_teddy_4b_avx512`)
  if ((op === "vpor" || op === "vpord" || op === "vpand" || op === "vpandd") && ins.dstReg !== null && ins.srcReg !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const src1Idx = parseVecRegIndex(ins.srcReg);
    const nLanes = vecRegWidthLanes(ins.dstReg);
    if (dstIdx < 0 || src1Idx < 0) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const isOr = op === "vpor" || op === "vpord";
    const bvOp = isOr ? "bvor" : "bvand";
    const a = getVecLanes(s, ins.srcReg, nLanes);
    const aSplat = uniformSplatByte(a);
    const src1WidthOk = vecRegWidthLanes(ins.srcReg) === nLanes;
    const aCmpRange = src1WidthOk ? getVecCmpRange(s, src1Idx, nLanes) : undefined;
    const aCmpBits = src1WidthOk ? s.vecCmpBits.get(src1Idx) : undefined;
    let b: string[];
    let bCmpRange: MaskRangeSummary | undefined = undefined;
    let bCmpBits: string[] | undefined = undefined;
    let bMemAddr: string | null = null;
    let bMemBase: string | null = null;
    if (ins.srcReg2 !== null) {
      const src2Idx = parseVecRegIndex(ins.srcReg2);
      const src2WidthOk = vecRegWidthLanes(ins.srcReg2) === nLanes;
      b = getVecLanes(s, ins.srcReg2, nLanes);
      bCmpRange = src2WidthOk ? getVecCmpRange(s, src2Idx, nLanes) : undefined;
      bCmpBits = src2WidthOk ? s.vecCmpBits.get(src2Idx) : undefined;
    } else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} mem` };
      bMemAddr = bindBv(s, 64, addr);
      bMemBase = calcMemBaseNoDisp(s, mem);
      b = loadVecLanes(s, s.mem, bMemAddr, nLanes);
    } else {
      return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    }
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const ai = a[i] as string;
      const bi = b[i] as string;
      if (isOr && ai === "#x00") out.push(bi);
      else if (isOr && bi === "#x00") out.push(ai);
      else if (!isOr && (ai === "#x00" || bi === "#x00")) out.push("#x00");
      else out.push(bindBv(s, 8, "(" + bvOp + " " + ai + " " + bi + ")"));
    }
    setVecLanes(s, ins.dstReg, out, true);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    // Track OR-masked memory window (`vpor ymm4, ymm2(mask), [rdi + rdx + disp]`)
    if (isOr && aSplat !== null && bMemAddr !== null && bMemBase !== null && mem !== null) {
      s.vecMemRange.set(dstIdx, {
        mem: s.mem,
        baseReg: bMemBase,
        disp: mem.disp,
        width: nLanes,
        laneWidth: nLanes,
        op: "or",
        orMask: aSplat,
        addrExpr: bMemAddr,
      });
    }
    // Track AND of two lane-exact byte-comparison masks (`vpand ymm4, ymm4, ymm8` -> 2-byte prefilter range).
    // Never combine OR-aggregated or width-mismatched summaries: AND-of-ORs admits cross-window false positives.
    if (
      !isOr &&
      aCmpRange !== undefined &&
      bCmpRange !== undefined &&
      aCmpRange.laneExact &&
      bCmpRange.laneExact &&
      aCmpRange.addr2 === undefined &&
      bCmpRange.addr2 === undefined &&
      aCmpRange.width === nLanes &&
      bCmpRange.width === nLanes &&
      aCmpRange.maskBits === nLanes &&
      bCmpRange.maskBits === nLanes &&
      aCmpRange.mem === bCmpRange.mem
    ) {
      const mr: MaskRangeSummary = {
        mem: aCmpRange.mem,
        addr: aCmpRange.addr,
        width: nLanes,
        maskBits: nLanes,
        laneExact: true,
        targetByte: aCmpRange.targetByte,
        addr2: bCmpRange.addr,
        targetByte2: bCmpRange.targetByte,
      };
      if (aCmpRange.baseExpr !== undefined) mr.baseExpr = aCmpRange.baseExpr;
      if (aCmpRange.disp !== undefined) mr.disp = aCmpRange.disp;
      if (aCmpRange.orMask !== undefined) mr.orMask = aCmpRange.orMask;
      if (bCmpRange.baseExpr !== undefined) mr.baseExpr2 = bCmpRange.baseExpr;
      if (bCmpRange.disp !== undefined) mr.disp2 = bCmpRange.disp;
      if (bCmpRange.orMask !== undefined) mr.orMask2 = bCmpRange.orMask;
      setVecCmpRange(s, dstIdx, nLanes, mr);
    }
    // Track OR of two contiguous comparison masks (`vpor ymm8, ymm4, ymm5` -> merged 64B/128B range)
    if (isOr && aCmpRange !== undefined && bCmpRange !== undefined) {
      const merged = mergeContiguousRanges(aCmpRange, bCmpRange);
      if (merged !== undefined) setVecCmpRange(s, dstIdx, nLanes, merged);
    }
    if (aCmpBits !== undefined && bCmpBits !== undefined && aCmpBits.length === nLanes && bCmpBits.length === nLanes) {
      const cb: string[] = [];
      for (let i = 0; i < nLanes; i++) {
        cb.push(bindBool(s, "(" + (isOr ? "or" : "and") + " " + (aCmpBits[i] as string) + " " + (bCmpBits[i] as string) + ")"));
      }
      s.vecCmpBits.set(dstIdx, cb);
    }
    return { ok: true, next: [s] };
  }

  if (op === "vpmovmskb" && ins.dstReg !== null && ins.srcReg !== null) {
    const srcIdx = parseVecRegIndex(ins.srcReg);
    const nLanes = vecRegWidthLanes(ins.srcReg);
    if (srcIdx < 0 || nLanes > 32) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpmovmskb" };
    const sr = getVecCmpRange(s, srcIdx, nLanes);
    const cmpBits = s.vecCmpBits.get(srcIdx);
    let bits: string[];
    if (cmpBits !== undefined && cmpBits.length === nLanes) {
      bits = cmpBits.slice();
    } else {
      const lanes = getVecLanes(s, ins.srcReg, nLanes);
      bits = [];
      for (let i = 0; i < nLanes; i++) {
        bits.push(bindBool(s, "(= ((_ extract 7 7) " + (lanes[i] as string) + ") #b1)"));
      }
    }
    if (sr !== undefined) {
      const azSym = getRangeAllZeroSym(s, sr);
      const maskSym = "t_" + String(s.nextSym.n);
      s.nextSym.n += 1;
      const decl = "(declare-const " + maskSym + " (_ BitVec 32))";
      const def = "(= (= " + maskSym + " #x00000000) " + azSym + ")";
      s.ssaDefs.push({ sym: maskSym, decl, def });
      chargeChars(s.termBudget, decl.length + def.length);
      s.gprBitLanes.set(maskSym, bits);
      s.gprRange.set(maskSym, sr);
      if (!writeReg(s, ins.dstReg, maskSym)) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpmovmskb dst" };
      return { ok: true, next: [s] };
    }
    let packed = nLanes === 16 ? "#x0000" : "";
    for (let i = nLanes - 1; i >= 0; i--) {
      const b = "(ite " + (bits[i] as string) + " #b1 #b0)";
      packed = packed.length === 0 ? b : "(concat " + packed + " " + b + ")";
    }
    const sym = bindBv(s, 32, packed);
    s.gprBitLanes.set(sym, bits);
    if (!writeReg(s, ins.dstReg, sym)) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpmovmskb dst" };
    return { ok: true, next: [s] };
  }

  if (op === "vpsrlw" && ins.dstReg !== null && ins.srcReg !== null && ins.immediate !== null) {
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const nLanes = vecRegWidthLanes(ins.dstReg);
    const shift = ins.immediate & 0xff;
    if (dstIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpsrlw" };
    const src = getVecLanes(s, ins.srcReg, nLanes);
    const out: string[] = [];
    for (let i = 0; i < nLanes; i += 2) {
      if (shift >= 16) {
        out.push("#x00", "#x00");
      } else {
        const w16 = "(concat " + (src[i + 1] as string) + " " + (src[i] as string) + ")";
        const sh = shift === 0 ? w16 : bindBv(s, 16, "(bvlshr " + w16 + " " + bvLit(shift, 16) + ")");
        out.push(bindBv(s, 8, "((_ extract 7 0) " + sh + ")"));
        out.push(bindBv(s, 8, "((_ extract 15 8) " + sh + ")"));
      }
    }
    setVecLanes(s, ins.dstReg, out, true);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    return { ok: true, next: [s] };
  }

  if (op === "vpshufb" && ins.dstReg !== null && ins.srcReg !== null) {
    if (hasNonZeroOpmask(ins) || hasEvexZeroing(ins)) {
      return { ok: false, code: "prove-unmodeled-insn", message: `masked vpshufb at offset 0x${ins.offset.toString(16)} is unmodeled` };
    }
    const dstIdx = parseVecRegIndex(ins.dstReg);
    const srcIdx = parseVecRegIndex(ins.srcReg);
    const nLanes = vecRegWidthLanes(ins.dstReg);
    if (dstIdx < 0 || srcIdx < 0) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpshufb" };
    const lutPtr = s.vecLutPtr.get(srcIdx);
    const lut = lutPtr === undefined ? getVecLanes(s, ins.srcReg, nLanes) : [];
    let idxLanes: string[];
    if (ins.srcReg2 !== null) idxLanes = getVecLanes(s, ins.srcReg2, nLanes);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpshufb mem" };
      idxLanes = loadVecLanes(s, s.mem, addr, nLanes);
    } else return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled vpshufb" };
    const out: string[] = [];
    for (let blk = 0; blk < nLanes; blk += 16) {
      for (let k = 0; k < 16; k++) {
        const ctl = idxLanes[blk + k] as string;
        if (lutPtr !== undefined) {
          const idx64 = "((_ zero_extend 56) (bvand " + ctl + " #x0f))";
          const sel = "(select " + lutPtr.mem + " (bvadd " + lutPtr.ptr + " " + idx64 + "))";
          const masked = "(ite (= ((_ extract 7 7) " + ctl + ") #b1) #x00 " + sel + ")";
          out.push(bindBv(s, 8, masked));
        } else {
          const idx4 = "(bvand " + ctl + " #x0f)";
          let res = lut[blk + 15] as string;
          for (let m = 14; m >= 0; m--) {
            res = "(ite (= " + idx4 + " " + bvLit(m, 8) + ") " + (lut[blk + m] as string) + " " + res + ")";
          }
          const masked = "(ite (= ((_ extract 7 7) " + ctl + ") #b1) #x00 " + res + ")";
          out.push(bindBv(s, 8, masked));
        }
      }
    }
    setVecLanes(s, ins.dstReg, out, true);
    s.vecMemRange.delete(dstIdx);
    s.vecCmpBits.delete(dstIdx);
    s.vecCmpRange.delete(dstIdx);
    return { ok: true, next: [s] };
  }

  if ((op === "vpcmpb" || op === "vpcmpub") && ins.dstReg !== null && ins.srcReg !== null && ins.dstReg.startsWith("k") && ins.immediate !== null) {
    if (hasNonZeroOpmask(ins) || hasEvexZeroing(ins)) {
      return { ok: false, code: "prove-unmodeled-insn", message: `masked ${op} at offset 0x${ins.offset.toString(16)} is unmodeled` };
    }
    const nLanes = vecRegWidthLanes(ins.srcReg);
    const a = getVecLanes(s, ins.srcReg, nLanes);
    let b: string[];
    if (ins.srcReg2 !== null) b = getVecLanes(s, ins.srcReg2, nLanes);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} mem` };
      b = loadVecLanes(s, s.mem, addr, nLanes);
    } else return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const pred = ins.immediate & 7;
    const out: string[] = [];
    for (let i = 0; i < 64; i++) {
      if (i >= nLanes) { out.push("false"); continue; }
      const ai = a[i] as string;
      const bi = b[i] as string;
      let cmp: string;
      if (pred === 0) cmp = "(= " + ai + " " + bi + ")";
      else if (pred === 4) cmp = "(not (= " + ai + " " + bi + "))";
      else if (pred === 1) cmp = (op === "vpcmpub" ? "(bvult " : "(bvslt ") + ai + " " + bi + ")";
      else if (pred === 2) cmp = (op === "vpcmpub" ? "(bvule " : "(bvsle ") + ai + " " + bi + ")";
      else if (pred === 3) cmp = "false";
      else if (pred === 5) cmp = (op === "vpcmpub" ? "(bvuge " : "(bvsge ") + ai + " " + bi + ")";
      else if (pred === 6) cmp = (op === "vpcmpub" ? "(bvugt " : "(bvsgt ") + ai + " " + bi + ")";
      else cmp = "true";
      out.push(bindBool(s, cmp));
    }
    s.kBits.set(ins.dstReg, out);
    s.kRange.delete(ins.dstReg);
    return { ok: true, next: [s] };
  }

  return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled x86-64 instruction '${op}' at offset 0x${ins.offset.toString(16)}` };
}

type LowerCtx = {
  spec: RoutineSpec;
  entryState: SymState;
  curState: SymState;
  paramBindings: Map<string, string>;
  paramTerms: Map<string, string>;
  retBindings: Map<string, string>;
  retExprs: Map<string, SpecExpr>;
  letTerms: Map<string, string>;
  vars: Map<string, string>;
  accTerm: string | null;
  elemTerm: string | null;
  elem2Term: string | null;
  accSort: SpecSort | null;
  elemSort: SpecSort | null;
  foldFnNames: Map<string, string>;
  nextQuantId: { n: number };
  termBudget: { remaining: number };
  /**
   * Memory the expressions' `pre` reads and "unchanged" claims are stated against. Set when a callee
   * summary is applied: the callee sees the caller's memory as of the call site, after the push.
   */
  preCallMem?: string;
};

/** The memory a `pre` read or an "unchanged" claim compares against. */
function preMemoryOf(ctx: LowerCtx): string {
  return ctx.preCallMem ?? ctx.entryState.mem;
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
  if (s === "u32") return 32;
  if (s === "u64") return 64;
  if (s === "u65") return 65;
  return 1;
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
      return p !== null && p.kind === "int" ? p.sort : "u64";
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
    case "lit": return expr.sort;
    case "bin": return exprSort(expr.a, ctx);
    case "bitnot": return exprSort(expr.x, ctx);
    case "zext": return expr.target;
    case "trunc": return expr.target;
    case "cmp":
    case "and":
    case "or":
    case "not":
    case "quant":
    case "mem_unchanged_all":
    case "frame_outside":
    case "flag":
      return "bool";
    case "ite": return exprSort(expr.thenExpr, ctx);
    case "load": return expr.width === 1 ? "u8" : "u64";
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
  /** SMT Bool obligation that no `udiv`/`urem` evaluated by this expression divides by zero (`"true"` when none). */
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
      const term = ctx.paramTerms.get(expr.name);
      if (term !== undefined) return { term, safe: "true" };
      const regName = ctx.paramBindings.get(expr.name);
      if (regName === undefined) return null;
      const t = readReg(ctx.entryState, regName);
      return t === null ? null : { term: t, safe: "true" };
    }
    case "result": {
      const loc = ctx.retBindings.get(expr.name);
      if (loc !== undefined) {
        if (loc === "cf") return { term: ctx.curState.cf, safe: "true" };
        if (loc === "zf") return { term: ctx.curState.zf, safe: "true" };
        if (loc === "sf") return { term: ctx.curState.sf, safe: "true" };
        if (loc === "of") return { term: ctx.curState.of, safe: "true" };
        const t = readReg(ctx.curState, loc);
        return t === null ? null : { term: t, safe: "true" };
      }
      const re = ctx.retExprs.get(expr.name);
      if (re !== undefined) return lowerExprChecked(re, ctx);
      return null;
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
    case "lit":
      return {
        term: expr.sort === "bool" ? (expr.boolValue ? "true" : "false") : u65ToSmt(expr.value, expr.sort),
        safe: "true",
      };
    case "bin": {
      const a = lowerExprChecked(expr.a, ctx);
      const b = lowerExprChecked(expr.b, ctx);
      if (a === null || b === null) return null;
      const opMap: Record<string, string> = {
        add: "bvadd", sub: "bvsub", mul: "bvmul", udiv: "bvudiv", urem: "bvurem",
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
      const cmpMap: Record<string, string> = { ult: "bvult", ule: "bvule", ugt: "bvugt", uge: "bvuge" };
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
      let base = ctx.paramTerms.get(expr.ptr) ?? null;
      if (base === null) {
        const baseReg = ctx.paramBindings.get(expr.ptr);
        if (baseReg === undefined) return null;
        base = readReg(ctx.entryState, baseReg);
      }
      const off = lowerExprChecked(expr.off, ctx);
      if (base === null || off === null) return null;
      const mem = expr.mem === "pre" ? preMemoryOf(ctx) : ctx.curState.mem;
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
      if (privBytes === 0) {
        return { term: "(= " + ctx.curState.mem + " " + preMemoryOf(ctx) + ")", safe: "true" };
      }
      const rsp0 = ctx.entryState.regs.get("rsp") as string;
      const lo = "(bvsub " + rsp0 + " " + bv64Int(privBytes) + ")";
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> (or (bvult " + fa + " " + lo + ") (bvuge " + fa + " " + rsp0 + ")) (= (select " + ctx.curState.mem + " " + fa + ") (select " + preMemoryOf(ctx) + " " + fa + "))))",
        safe: "true",
      };
    }
    case "frame_outside": {
      let base = ctx.paramTerms.get(expr.ptr) ?? null;
      if (base === null) {
        const baseReg = ctx.paramBindings.get(expr.ptr);
        if (baseReg === undefined) return null;
        base = readReg(ctx.entryState, baseReg);
      }
      const off = lowerExprChecked(expr.off, ctx);
      const len = lowerExprChecked(expr.len, ctx);
      if (base === null || off === null || len === null) return null;
      const wLo = "(bvadd " + base + " " + off.term + ")";
      const wHi = "(bvadd " + wLo + " " + len.term + ")";
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      const outWindow = "(or (bvult " + fa + " " + wLo + ") (bvuge " + fa + " " + wHi + "))";
      const privBytes = ctx.spec.stackBytes + ctx.spec.redZoneBytes;
      let guard = outWindow;
      if (privBytes > 0) {
        const rsp0 = ctx.entryState.regs.get("rsp") as string;
        const privLo = "(bvsub " + rsp0 + " " + bv64Int(privBytes) + ")";
        const outPriv = "(or (bvult " + fa + " " + privLo + ") (bvuge " + fa + " " + rsp0 + "))";
        guard = "(and " + outWindow + " " + outPriv + ")";
      }
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> " + guard + " (= (select " + ctx.curState.mem + " " + fa + ") (select " + preMemoryOf(ctx) + " " + fa + "))))",
        safe: andSafe([off.safe, len.safe]),
      };
    }
    case "reg": {
      if (!validateX64LocForSort(expr.name, expr.sort, false).ok) {
        const uIdx = expr.name.indexOf("_");
        let validVecLane = false;
        if (uIdx > 3) {
          const vPart = expr.name.slice(0, uIdx);
          const lPart = expr.name.slice(uIdx + 1);
          const vIdx = parseVecRegIndex(vPart);
          if (vIdx >= 0) {
            if (lPart.startsWith("b") && expr.sort === "u8") {
              const bi = Number(lPart.slice(1));
              const maxB = vPart.startsWith("zmm") ? 64 : vPart.startsWith("ymm") ? 32 : 16;
              if (Number.isInteger(bi) && bi >= 0 && bi < maxB) validVecLane = true;
            } else if (lPart.startsWith("q") && expr.sort === "u64") {
              const qi = Number(lPart.slice(1));
              const maxQ = vPart.startsWith("zmm") ? 8 : vPart.startsWith("ymm") ? 4 : 2;
              if (Number.isInteger(qi) && qi >= 0 && qi < maxQ) validVecLane = true;
            }
          }
        }
        if (!validVecLane) return null;
      }
      const t = readReg(ctx.curState, expr.name);
      return t === null ? null : { term: t, safe: "true" };
    }
    case "flag": {
      if (expr.name === "cf") return { term: ctx.curState.cf, safe: "true" };
      if (expr.name === "zf") return { term: ctx.curState.zf, safe: "true" };
      if (expr.name === "sf") return { term: ctx.curState.sf, safe: "true" };
      if (expr.name === "of") return { term: ctx.curState.of, safe: "true" };
      return null;
    }
  }
}

function lowerExpr(expr: SpecExpr, ctx: LowerCtx): string | null {
  const r = lowerExprChecked(expr, ctx);
  if (r === null) return null;
  return r.safe === "true" ? r.term : "(and " + r.safe + " " + r.term + ")";
}

const ABI_RET_REGS: readonly string[] = ["rax", "rdx"];

type BindingsResult =
  | { ok: true; paramBindings: Map<string, string>; retBindings: Map<string, string> }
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
  if (hints !== null) {
    for (let i = 0; i < hints.regBindings.length; i++) {
      const rb = hints.regBindings[i] as ProofHints["regBindings"][number];
      if (hintParamMap.has(rb.param)) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `duplicate reg_binding for parameter '${rb.param}'` };
      }
      hintParamMap.set(rb.param, rb.reg);
    }
    for (let i = 0; i < hints.retBindings.length; i++) {
      const rb = hints.retBindings[i] as ProofHints["retBindings"][number];
      if (hintRetMap.has(rb.result)) {
        return { ok: false, code: "prove-duplicate-reg-binding", message: `duplicate ret_binding for result '${rb.result}'` };
      }
      hintRetMap.set(rb.result, rb.loc);
    }
  }

  const paramBindings = new Map<string, string>();
  const usedParamBases = new Map<string, string>();
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const pSort: SpecSort = p.kind === "int" ? p.sort : "u64";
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
    } else if (i < ABI_PARAM_REGS.length) {
      chosenReg = subRegForSort(ABI_PARAM_REGS[i] as string, pSort);
    } else {
      return {
        ok: false,
        code: "prove-abi-overflow",
        message: `parameter '${p.name}' at index ${String(i)} exceeds the ${String(ABI_PARAM_REGS.length)} System V x86-64 register arguments and has no explicit register binding`,
      };
    }

    let locKey: string;
    if (extLoc !== null) {
      if (extLoc.kind === "vec_lut16") {
        if (p.kind !== "ptr" || p.fixedSpan !== 16) {
          return { ok: false, code: "prove-invalid-bindings", message: `parameter '${p.name}': '${chosenReg}' requires a 16-byte fixed_span ptr parameter` };
        }
      } else if (p.kind !== "int" || p.sort !== "u8") {
        return { ok: false, code: "prove-invalid-bindings", message: `parameter '${p.name}': '${chosenReg}' requires a u8 parameter` };
      }
      locKey = extLoc.key;
    } else {
      const sortCheck = validateX64LocForSort(chosenReg, pSort, false);
      if (!sortCheck.ok) {
        return {
          ok: false,
          code: "prove-invalid-bindings",
          message: `parameter '${p.name}': ${sortCheck.message}`,
        };
      }
      locKey = "gpr:" + (canonicalX64RegBase(chosenReg) as string);
    }
    const prevParam = usedParamBases.get(locKey);
    if (prevParam !== undefined) {
      return {
        ok: false,
        code: "prove-duplicate-reg-binding",
        message: `architectural location '${locKey}' is bound to multiple parameters ('${prevParam}' and '${p.name}')`,
      };
    }
    usedParamBases.set(locKey, p.name);
    paramBindings.set(p.name, chosenReg);
  }

  const retBindings = new Map<string, string>();
  const usedRetLocs = new Map<string, string>();
  const retExprNames = new Set<string>();
  if (hints !== null && hints.retExprs !== undefined) {
    for (let i = 0; i < hints.retExprs.length; i++) {
      retExprNames.add((hints.retExprs[i] as NonNullable<ProofHints["retExprs"]>[number]).result);
    }
  }
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    const hintLoc = hintRetMap.get(r.name);
    if (retExprNames.has(r.name)) {
      if (r.abiReg !== undefined) {
        return {
          ok: false,
          code: "prove-contract-reg-conflict",
          message: `ret_exprs['${r.name}'] conflicts with contract return register '${r.abiReg}'`,
        };
      }
      if (hintLoc !== undefined) {
        return {
          ok: false,
          code: "prove-contract-reg-conflict",
          message: `ret_exprs['${r.name}'] conflicts with ret_bindings['${r.name}'] = '${hintLoc}'`,
        };
      }
      continue;
    }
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

    const retSortCheck = validateX64LocForSort(chosenLoc, r.sort, true);
    if (!retSortCheck.ok) {
      return {
        ok: false,
        code: "prove-invalid-bindings",
        message: `result '${r.name}': ${retSortCheck.message}`,
      };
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

  return { ok: true, paramBindings, retBindings };
}

type CalleeExecCtx = {
  byTarget: Map<number, CalleeSummaryHint>;
  baseCtx: LowerCtx;
};

type PreCallObligation = {
  siteOffset: number;
  target: number;
  isCall: boolean;
  undefDecls: string[];
  ssaDefs: SsaDef[];
  path: string[];
  goals: string[];
};

function applyCalleeSummary(
  st: SymState,
  summary: CalleeSummaryHint,
  baseCtx: LowerCtx,
  isCall: boolean,
  siteOffset: number,
  preCallSink: PreCallObligation[] | null,
): { ok: true } | { ok: false; code: string; message: string } {
  const preCtx: LowerCtx = { ...baseCtx, curState: st, vars: new Map<string, string>(), preCallMem: st.mem };
  const preGoals: string[] = [];
  for (let i = 0; i < summary.requires.length; i++) {
    const req = lowerExpr(summary.requires[i] as SpecExpr, preCtx);
    if (req === null) return { ok: false, code: "prove-lower-error", message: "cannot lower callee_summary.requires" };
    preGoals.push(req);
  }
  const curRsp = st.regs.get("rsp") as string;
  // A direct `call` pushes the 8-byte return address at `[curRsp - 8, curRsp)`. Every other check
  // below is stated against memory that already holds it.
  const retSlotLo = isCall ? "(bvsub " + curRsp + " " + bv64Int(8) + ")" : null;
  if (!isCall) {
    // A tail-called callee returns directly using the caller's stack frame, so `rsp == s0_rsp`
    // and the saved return address at `[s0_rsp, s0_rsp + 8)` must be intact before the tail jump.
    preGoals.push("(= " + curRsp + " s0_rsp)");
    if (st.mem !== "s0_mem") {
      for (let rb = 0; rb < 8; rb++) {
        const ra = rb === 0 ? "s0_rsp" : "(bvadd s0_rsp " + bv64Int(rb) + ")";
        preGoals.push("(= (select " + st.mem + " " + ra + ") (select s0_mem " + ra + "))");
      }
    }
  } else if (preCallSink !== null) {
    // Direct `call` writes the 8-byte return address to `[curRsp - 8, curRsp)`, which must be writable.
    recordMemAccess(st, "(bvsub " + curRsp + " " + bv64Int(8) + ")", bv64Int(8), "write");
  }
  const calleePrivBytes = summary.stackBytes ?? 0;
  // Check every implicit callee precondition (integer bounds, pointer non-null/non-wrap,
  // and callee private-stack non-underflow & pointer disjointness) against pre-call state.
  if (summary.implicitParams !== undefined) {
    const readImplicitSpan64 = (spanReg: string | null, spanSort: SpecSort | null, fixedSpan: number | null): string | null => {
      if (spanReg !== null) {
        const raw = readReg(st, spanReg);
        if (raw === null) return null;
        if (spanSort === "u32") return "((_ zero_extend 32) " + raw + ")";
        if (spanSort === "u8") return "((_ zero_extend 56) " + raw + ")";
        return raw;
      }
      if (fixedSpan !== null) return bv64Int(fixedSpan);
      return null;
    };
    const calleeRsp = isCall ? "(bvsub " + curRsp + " " + bv64Int(8) + ")" : curRsp;
    const calleePrivLo = calleePrivBytes > 0 ? "(bvsub " + calleeRsp + " " + bv64Int(calleePrivBytes) + ")" : null;
    if (calleePrivBytes > 0) {
      if (isCall) preGoals.push("(bvuge " + curRsp + " " + bv64Int(8) + ")");
      preGoals.push("(bvuge " + calleeRsp + " " + bv64Int(calleePrivBytes + 16) + ")");
    }
    for (let i = 0; i < summary.implicitParams.length; i++) {
      const ip = summary.implicitParams[i] as NonNullable<CalleeSummaryHint["implicitParams"]>[number];
      const argTerm = readReg(st, ip.reg);
      if (argTerm === null) {
        return { ok: false, code: "prove-binding-error", message: `invalid callee implicit parameter register '${ip.reg}'` };
      }
      if (ip.kind === "int") {
        if (ip.min !== null) preGoals.push("(bvuge " + argTerm + " " + u65ToSmt(ip.min, ip.sort) + ")");
        if (ip.max !== null) preGoals.push("(bvule " + argTerm + " " + u65ToSmt(ip.max, ip.sort) + ")");
      } else {
        const spanTerm = readImplicitSpan64(ip.spanReg, ip.spanSort, ip.fixedSpan);
        if (spanTerm === null) {
          return {
            ok: false,
            code: "prove-callee-binding-mismatch",
            message: `callee pointer '${ip.reg}' has no bounded span`,
          };
        }
        if (!ip.nullable) preGoals.push("(not (= " + argTerm + " " + bv64Int(0) + "))");
        const endExpr = "(bvadd " + argTerm + " " + spanTerm + ")";
        const noWrap = "(bvuge " + endExpr + " " + argTerm + ")";
        preGoals.push(noWrap);
        if (calleePrivLo !== null) {
          const disj = "(or (bvule " + endExpr + " " + calleePrivLo + ") (bvuge " + argTerm + " " + calleeRsp + "))";
          preGoals.push(disj);
        }
        if (retSlotLo !== null && (ip.access === "write" || ip.access === "readwrite")) {
          // Output that spans the return-address slot cannot be described by a summary: the callee
          // would overwrite the return address it has to return through. An empty input touches
          // nothing, so it stays in the domain.
          preGoals.push(
            "(or (bvule " + endExpr + " " + retSlotLo + ") (bvuge " + argTerm + " " + curRsp + ") (= " + spanTerm + " " + bv64Int(0) + "))",
          );
        }
        if (ip.access === "read" || ip.access === "readwrite") {
          recordMemAccess(st, argTerm, spanTerm, "read");
        }
        if (ip.access === "write" || ip.access === "readwrite") {
          recordMemAccess(st, argTerm, spanTerm, "write");
        }
      }
    }
  } else if (calleePrivBytes > 0) {
    const calleeRsp = isCall ? "(bvsub " + curRsp + " " + bv64Int(8) + ")" : curRsp;
    if (isCall) preGoals.push("(bvuge " + curRsp + " " + bv64Int(8) + ")");
    preGoals.push("(bvuge " + calleeRsp + " " + bv64Int(calleePrivBytes + 16) + ")");
  }
  if (preCallSink !== null) {
    if (preGoals.length > 0) {
      preCallSink.push({
        siteOffset,
        target: summary.target,
        isCall,
        undefDecls: st.undefDecls.slice(),
        ssaDefs: st.ssaDefs.slice(),
        path: st.path.slice(),
        goals: preGoals,
      });
    }
  } else {
    for (let i = 0; i < preGoals.length; i++) st.safetyObligations.push(preGoals[i] as string);
  }
  // Snapshot pre-call GPR values before clobbers so postcondition expressions referencing
  // pre-call argument registers (`__pre_rdi`, etc.) cannot read clobbered post-call symbols.
  const preVars = new Map<string, string>();
  for (const [rName, rVal] of st.regs) {
    preVars.set("__pre_" + rName, rVal);
  }
  // The `call` push is modeled before the callee's guarantees: they describe memory that already
  // holds the return address at `[rsp - 8, rsp)`, and the slot still holds it when the callee
  // returns. The return address value is an uninterpreted 64-bit symbol.
  const retAddrSym = retSlotLo === null ? null : "ra_" + String(st.nextSym.n);
  let pushMem: string | null = null;
  if (retSlotLo !== null && retAddrSym !== null) {
    st.nextSym.n += 1;
    const raDecl = "(declare-const " + retAddrSym + " (_ BitVec 64))";
    st.undefDecls.push(raDecl);
    chargeChars(st.termBudget, raDecl.length);
    let m = st.mem;
    for (let b = 0; b < 8; b++) {
      m = "(store " + m + " " + retSlotByteAddr(retSlotLo, b) + " " + retAddrByte(retAddrSym, b) + ")";
    }
    pushMem = m;
    chargeChars(st.termBudget, pushMem.length);
  }
  let memHavocked = false;
  for (let i = 0; i < summary.clobbers.length; i++) {
    const cl = summary.clobbers[i] as string;
    if (cl === "mem") {
      const sym = "um_" + String(st.nextSym.n);
      st.nextSym.n += 1;
      const decl = "(declare-const " + sym + " (Array (_ BitVec 64) (_ BitVec 8)))";
      st.undefDecls.push(decl);
      chargeChars(st.termBudget, decl.length);
      st.mem = sym;
      memHavocked = true;
    } else if (cl === "flags" || cl === "rflags" || cl === "eflags") {
      // Flags are unconditionally havoced below.
    } else if (/^k[0-7]$/.test(cl)) {
      st.kBits.delete(cl);
      st.kRange.delete(cl);
    } else {
      const vecIdx = parseVecRegIndex(cl);
      if (vecIdx >= 0) {
        havocVecReg(st, vecIdx);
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
      // A callee that clobbers memory still returns through the slot it was pushed: bind those
      // eight bytes to the return address, so a guarantee cannot claim other contents there.
      for (let b = 0; b < 8; b++) {
        const eq = "(= (select " + st.mem + " " + retSlotByteAddr(retSlotLo, b) + ") " + retAddrByte(retAddrSym, b) + ")";
        st.path.push(eq);
        chargeChars(st.termBudget, eq.length);
      }
    }
  }
  const postCtx: LowerCtx = { ...baseCtx, curState: st, vars: preVars, preCallMem: st.mem };
  for (let i = 0; i < summary.ensures.length; i++) {
    const ens = lowerExpr(summary.ensures[i] as SpecExpr, postCtx);
    if (ens === null) return { ok: false, code: "prove-lower-error", message: "cannot lower callee_summary.ensures" };
    st.path.push(ens);
  }
  // Model `call` writing the 8-byte return address at [rsp - 8, rsp) and the callee / ABI
  // clobbering stack memory below `rsp` (return slot + at least the 128-byte SysV red zone,
  // plus any declared callee or caller private stack below `rsp`).
  const callerPrivBytes = baseCtx.spec.stackBytes + baseCtx.spec.redZoneBytes;
  const minCallBytes = (isCall ? 8 : 0) + Math.max(calleePrivBytes, 128);
  const preCallMem = st.mem;
  const nextMem = "um_" + String(st.nextSym.n);
  st.nextSym.n += 1;
  const memDecl = "(declare-const " + nextMem + " (Array (_ BitVec 64) (_ BitVec 8)))";
  st.undefDecls.push(memDecl);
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

function runAcyclic(
  insnMap: Map<number, DecodedInsn>,
  rawBytes: readonly number[],
  start: SymState,
  stopOffsets: Set<number>,
  exitOffsets: Set<number>,
  calleeCtx: CalleeExecCtx | null,
): { ok: true; exits: SymState[]; preCalls: PreCallObligation[]; memChecks: MemAccessObligation[] } | { ok: false; code: string; message: string } {
  const codeLen = rawBytes.length;
  const allowedExternalTargets = new Set<number>(exitOffsets);
  if (calleeCtx !== null) {
    for (const [tgt, sum] of calleeCtx.byTarget) {
      if (sum.tailCall) allowedExternalTargets.add(tgt);
    }
  }
  const memChecks: MemAccessObligation[] = [];
  const startWithSink = cloneState(start);
  startWithSink.memCheckSink = memChecks;
  const work: { st: SymState; steps: number; seen: Set<number> }[] = [{ st: startWithSink, steps: 0, seen: new Set<number>() }];
  const exits: SymState[] = [];
  const preCalls: PreCallObligation[] = [];
  while (work.length > 0) {
    const item = work.pop() as { st: SymState; steps: number; seen: Set<number> };
    const st = item.st;
    if (st.loc.kind === "returned") {
      exits.push(st);
      continue;
    }
    const off = st.loc.offset;
    if (item.steps > 0 && calleeCtx !== null) {
      const tailSum = calleeCtx.byTarget.get(off);
      if (tailSum !== undefined) {
        if (!tailSum.tailCall) {
          return {
            ok: false,
            code: "prove-callee-edge-mismatch",
            message: `tail jump to 0x${off.toString(16)} cannot use --callee; use --callee-tail`,
          };
        }
        const applied = applyCalleeSummary(st, tailSum, calleeCtx.baseCtx, false, off, preCalls);
        if (!applied.ok) return applied;
        st.loc = { kind: "returned" };
        st.tailExited = true;
        exits.push(st);
        continue;
      }
    }
    if (item.steps > 0 && exitOffsets.has(off)) {
      st.loc = { kind: "returned" };
      exits.push(st);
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
        code: "prove-missing-invariant",
        message: `symbolic execution exceeded ${String(MAX_ACYCLIC_STEPS)} steps near offset 0x${off.toString(16)} (supply a loop invariant in proof.json)`,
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
    const nextSeen = new Set<number>(item.seen);
    nextSeen.add(off);
    if (ins.opName === "call" && ins.branchTarget !== null) {
      const summary = calleeCtx !== null ? calleeCtx.byTarget.get(ins.branchTarget) : undefined;
      if (summary === undefined) {
        if (exitOffsets.has(ins.branchTarget)) {
          const nextSt = cloneState(st);
          nextSt.loc = { kind: "returned" };
          nextSt.tailExited = true;
          exits.push(nextSt);
          continue;
        }
        return {
          ok: false,
          code: "prove-unverified-callee",
          message: `call to 0x${ins.branchTarget.toString(16)} at 0x${ins.offset.toString(16)} has no verified callee (--callee)`,
        };
      }
      if (summary.tailCall) {
        return {
          ok: false,
          code: "prove-callee-edge-mismatch",
          message: `direct call to 0x${ins.branchTarget.toString(16)} at 0x${ins.offset.toString(16)} cannot use --callee-tail; use --callee`,
        };
      }
      const nextSt = cloneState(st);
      const applied = applyCalleeSummary(nextSt, summary, (calleeCtx as CalleeExecCtx).baseCtx, true, ins.offset, preCalls);
      if (!applied.ok) return applied;
      nextSt.loc = { kind: "at", offset: ins.offset + ins.length };
      work.push({ st: nextSt, steps: item.steps + 1, seen: nextSeen });
      continue;
    }
    const stepped = stepInsn(st, ins, rawBytes, allowedExternalTargets);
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
  return { ok: true, exits, preCalls, memChecks };
}

function makeVc(name: string, kind: SmtVcKind, lines: string[], qfPartsLines?: string[][]): SmtVc | null {
  const smt2 = lines.join("\n") + "\n";
  if (smt2.length > MAX_VC_CHARS) return null;
  let qfParts: string[] | undefined = undefined;
  if (qfPartsLines !== undefined && qfPartsLines.length > 0) {
    const out: string[] = [];
    for (let i = 0; i < qfPartsLines.length; i++) {
      const q = (qfPartsLines[i] as string[]).join("\n") + "\n";
      if (q.length > MAX_VC_CHARS) {
        out.length = 0;
        break;
      }
      out.push(q);
    }
    if (out.length > 0) qfParts = out;
  }
  const qfSmt2 = kind === "proof" && qfParts !== undefined && qfParts.length === 1 && name.indexOf("_mem_bounds_") < 0 ? qfParts[0] : undefined;
  return { name, kind, smt2, qfSmt2, qfParts, sha256: sha256Text(smt2) };
}

/** Splits a top-level `(and c1 c2 ... cn)` S-expression into its conjuncts (recursively flattening nested top-level `and`s). */
function splitTopAnds(expr: string): string[] {
  const trimmed = expr.trim();
  if (!trimmed.startsWith("(and ") || !trimmed.endsWith(")")) return [trimmed];
  const out: string[] = [];
  let i = 5;
  const end = trimmed.length - 1;
  while (i < end) {
    while (i < end && trimmed.charCodeAt(i) === 0x20) i += 1;
    if (i >= end) break;
    if (trimmed.charCodeAt(i) === 0x28) {
      const close = findMatchingParenSmt(trimmed, i);
      if (close < 0 || close > end) return [trimmed];
      const sub = trimmed.slice(i, close + 1);
      const flat = splitTopAnds(sub);
      for (let k = 0; k < flat.length; k++) out.push(flat[k] as string);
      i = close + 1;
    } else {
      let j = i;
      while (j < end && trimmed.charCodeAt(j) !== 0x20) j += 1;
      out.push(trimmed.slice(i, j));
      i = j;
    }
  }
  return out.length > 0 ? out : [trimmed];
}

type FoldAxiomInfo = {
  fnName: string;
  stepIdx: string;
  cntTerm: string;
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

function isSmtIdentChar(c: number): boolean {
  return (
    (c >= 0x41 && c <= 0x5a) ||
    (c >= 0x61 && c <= 0x7a) ||
    (c >= 0x30 && c <= 0x39) ||
    c === 0x5f
  );
}

function substSmtSymbol(expr: string, sym: string, repl: string): string {
  let out = "";
  let i = 0;
  while (i < expr.length) {
    const idx = expr.indexOf(sym, i);
    if (idx < 0) {
      out += expr.slice(i);
      break;
    }
    const prevOk = idx === 0 || !isSmtIdentChar(expr.charCodeAt(idx - 1));
    const end = idx + sym.length;
    const nextOk = end === expr.length || !isSmtIdentChar(expr.charCodeAt(end));
    if (prevOk && nextOk) {
      out += expr.slice(i, idx) + repl;
      i = end;
    } else {
      out += expr.slice(i, idx + 1);
      i = idx + 1;
    }
  }
  return out;
}

/**
 * Sound ∀-elimination weakening for fold proof VCs: replaces each fold's quantified step
 * axiom `forall fn. step(fn)` with its ground instances at the `(fold_I arg)` terms already
 * appearing in `preInv` / `goal`. Because `H => H_weak`, `unsat` on the resulting QF_ABV VC
 * mathematically guarantees `unsat` on the full quantified VC.
 */
function buildFoldQfWeakeningLines(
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

  // Separate any `(forall ((fa_...` frame conjuncts from quantifier-free conjuncts in `preInv` and `path`.
  const preInvQfCjs: string[] = [];
  const preInvFaForalls: { varName: string; body: string }[] = [];
  if (preInv !== null) {
    const rawPreCjs = splitTopAnds(preInv);
    for (let i = 0; i < rawPreCjs.length; i++) {
      const cj = rawPreCjs[i] as string;
      if (cj.indexOf("(exists ") >= 0) return null;
      if (cj.indexOf("(forall ") >= 0) {
        if (cj.indexOf("(forall ((fa_") !== 0) return null;
        const parsed = parseQuantBv64At(cj, 0);
        if (parsed === null || parsed.endIdx !== cj.length - 1) return null;
        preInvFaForalls.push({ varName: parsed.varName, body: parsed.body });
      } else {
        preInvQfCjs.push(cj);
      }
    }
  }
  const preInvQf: string | null =
    preInvQfCjs.length === 0
      ? null
      : preInvQfCjs.length === 1
        ? (preInvQfCjs[0] as string)
        : "(and " + preInvQfCjs.join(" ") + ")";
  const pathQf: string[] = [];
  const pathFaForalls: { varName: string; body: string }[] = [];
  for (let i = 0; i < path.length; i++) {
    const pk = path[i] as string;
    if (pk.indexOf("(forall ((fa_") === 0) {
      const pp = parseQuantBv64At(pk, 0);
      if (pp !== null && pp.endIdx === pk.length - 1) {
        pathFaForalls.push({ varName: pp.varName, body: pp.body });
        continue;
      }
    }
    if (pk.indexOf("(forall ") >= 0 || pk.indexOf("(exists ") >= 0) continue;
    pathQf.push(pk);
  }
  const allFaForalls: { varName: string; body: string }[] = [...preInvFaForalls, ...pathFaForalls];
  const pushSelectInsts = (out: string[], scanTextLocal: string, faList: readonly { varName: string; body: string }[]): void => {
    if (faList.length === 0) return;
    const seenAddrs = new Set<string>();
    let mpos = 0;
    let mcnt = 0;
    while (mpos < scanTextLocal.length && mcnt < 128) {
      const idx = scanTextLocal.indexOf("(select ", mpos);
      if (idx < 0) break;
      const end = findMatchingParenSmt(scanTextLocal, idx);
      if (end < 0) break;
      const sp1 = scanTextLocal.indexOf(" ", idx + 8);
      if (sp1 > 0 && sp1 < end) {
        const memNm = scanTextLocal.slice(idx + 8, sp1).trim();
        const addr = scanTextLocal.slice(sp1 + 1, end).trim();
        if (memNm !== "s0_mem" && addr.length > 0 && addr.indexOf("(forall") < 0 && !seenAddrs.has(addr)) {
          seenAddrs.add(addr);
          for (let fi = 0; fi < faList.length; fi++) {
            const ff = faList[fi] as { varName: string; body: string };
            out.push("(assert " + substSmtSymbol(ff.body, ff.varName, addr) + ")");
          }
          mcnt += 1;
        }
      }
      mpos = idx + 8;
    }
  };

  // Separate any `(forall ((fa_...` frame conjuncts from quantifier-free fold conjuncts.
  const allGoalConjuncts = splitTopAnds(goal);
  const frameParts: string[][] = [];
  const qfGoalConjuncts: string[] = [];
  for (let i = 0; i < allGoalConjuncts.length; i++) {
    const cj = allGoalConjuncts[i] as string;
    if (cj.indexOf("(forall ") >= 0) {
      const fIdx = cj.indexOf("(forall ((fa_");
      if (fIdx !== 0) return null;
      const parsed = parseQuantBv64At(cj, 0);
      if (parsed === null || parsed.endIdx !== cj.length - 1) return null;
      if (parsed.body.indexOf("(forall ") >= 0 || parsed.body.indexOf("(exists ") >= 0) return null;
      const sk = "sk_fa";
      const fp: string[] = ["(set-logic QF_AUFBV)", ...headerDecls, "(declare-const " + sk + " (_ BitVec 64))"];
      for (let k = 0; k < preAsserts.length; k++) fp.push("(assert " + (preAsserts[k] as string) + ")");
      if (preInvQf !== null) fp.push("(assert " + preInvQf + ")");
      for (let k = 0; k < preInvFaForalls.length; k++) {
        const pf = preInvFaForalls[k] as { varName: string; body: string };
        fp.push("(assert " + substSmtSymbol(pf.body, pf.varName, sk) + ")");
      }
      for (let k = 0; k < defs.length; k++) fp.push("(assert " + (defs[k] as string) + ")");
      for (let k = 0; k < pathQf.length; k++) fp.push("(assert " + (pathQf[k] as string) + ")");
      for (let k = 0; k < pathFaForalls.length; k++) {
        const pf = pathFaForalls[k] as { varName: string; body: string };
        fp.push("(assert " + substSmtSymbol(pf.body, pf.varName, sk) + ")");
      }
      fp.push("(assert (not " + substSmtSymbol(parsed.body, parsed.varName, sk) + "))");
      fp.push("(check-sat)");
      frameParts.push(fp);
    } else {
      qfGoalConjuncts.push(cj);
    }
  }
  const qfGoal = qfGoalConjuncts.length === 0 ? "true" : qfGoalConjuncts.length === 1 ? (qfGoalConjuncts[0] as string) : "(and " + qfGoalConjuncts.join(" ") + ")";
  const scanText = (preInvQf ?? "") + " " + qfGoal;
  // Detect 64-byte popcnt step (8 chunk sums of 8 `(ite tb_... 1 0)` lanes) OR
  // 16-byte SSE2 `psadbw` step (2 chunk sums of 8 `((_ zero_extend 56) t_L)` lanes where each `t_L` is `(ite tb_... #xff #x00)`).
  const chunkSyms: string[] = [];
  const chunkDefs: string[] = [];
  const psadSyms: string[] = [];
  const psadDefs: string[] = [];
  for (let d = 0; d < defs.length; d++) {
    const df = defs[d] as string;
    if (df.indexOf("(ite tb_") >= 0 && df.startsWith("(= t_")) {
      const sp = df.indexOf(" ", 3);
      if (sp > 3) {
        chunkSyms.push(df.slice(3, sp));
        chunkDefs.push(df);
      }
    } else if (df.indexOf("((_ zero_extend 56) t_") >= 0 && df.startsWith("(= t_")) {
      const sp = df.indexOf(" ", 3);
      if (sp > 3) {
        psadSyms.push(df.slice(3, sp));
        psadDefs.push(df);
      }
    }
  }

  // 128-byte AVX2 `4 x vpcmpeqb` + `vpaddb` + `vpsubb` step (128 `(ite tb_ #xff #x00)` lanes -> 32 `bvsub` lanes):
  const cmpIteLanes: { sym: string; tb: string; def: string }[] = [];
  const bvsubLanes: { sym: string; a: string; b: string; def: string }[] = [];
  for (let d = 0; d < defs.length; d++) {
    const df = defs[d] as string;
    if (df.startsWith("(= t_") && df.indexOf(" #xff #x00))") >= 0 && df.indexOf("(ite tb_") >= 0) {
      const sp = df.indexOf(" ", 3);
      const tbIdx = df.indexOf("tb_");
      const tbEnd = df.indexOf(" ", tbIdx);
      if (sp > 3 && tbIdx > 0 && tbEnd > tbIdx) {
        cmpIteLanes.push({ sym: df.slice(3, sp), tb: df.slice(tbIdx, tbEnd), def: df });
      }
    } else if (df.startsWith("(= t_") && df.indexOf(" (bvsub ") > 0) {
      const sp = df.indexOf(" ", 3);
      const subStart = df.indexOf("(bvsub ");
      const subEnd = findMatchingParenSmt(df, subStart);
      if (sp > 3 && subStart > 0 && subEnd > subStart) {
        const inner = df.slice(subStart + 7, subEnd).trim();
        const mid = inner.indexOf(" ");
        if (mid > 0) {
          const a = inner.slice(0, mid).trim();
          const b = inner.slice(mid + 1).trim();
          if (a.indexOf(" ") < 0 && b.indexOf(" ") < 0 && (a.startsWith("ub_") || a.startsWith("t_") || a === "#x00")) {
            bvsubLanes.push({ sym: df.slice(3, sp), a, b, def: df });
          }
        }
      }
    }
  }
  if (cmpIteLanes.length === 128 && bvsubLanes.length >= 32 && foldInfos.length === 1) {
    const info = foldInfos[0] as FoldAxiomInfo;
    const callPfx = "(" + info.fnName + " ";
    const preArgs: string[] = [];
    if (preInv !== null) {
      let pos = 0;
      while (pos < preInv.length) {
        const idx = preInv.indexOf(callPfx, pos);
        if (idx < 0) break;
        const end = findMatchingParenSmt(preInv, idx);
        if (end < 0) break;
        const arg = preInv.slice(idx + callPfx.length, end).trim();
        if (arg.length > 0 && preArgs.indexOf(arg) < 0) preArgs.push(arg);
        pos = idx + callPfx.length;
      }
    }
    if (preArgs.length === 1) {
      const baseArg = preArgs[0] as string;
      const laneSubs = bvsubLanes.slice(0, 32);
      const parts: string[][] = [...frameParts];
      const end128 = "(bvadd " + baseArg + " #x0000000000000080)";
      const boundLemma = "(and (bvuge " + end128 + " " + baseArg + ") (bvule " + end128 + " " + info.cntTerm + "))";

      // Index defs by symbol name for O(1) dependency extraction per lane/chunk.
      const defBySym = new Map<string, string>();
      for (let i = 0; i < defs.length; i++) {
        const df = defs[i] as string;
        if (df.startsWith("(= ")) {
          const sp = df.indexOf(" ", 3);
          if (sp > 3) defBySym.set(df.slice(3, sp), df);
        }
      }

      // Split `preInvQf` conjuncts so each tiny sub-lemma only receives the conjuncts it needs
      // (drops 32-lane sums from 8-byte chunks & bounds -> 15 ms per sub-VC instead of >3 s!).
      const preInvCjs = preInvQfCjs;
      const memEqCjs = preInvCjs.filter((c) => c.indexOf("_mem ") >= 0 && c.indexOf("s0_mem") >= 0);
      const gprBoundCjs = preInvCjs.filter((c) => c.indexOf("ub_") < 0 && c.indexOf("fold_") < 0 && c.indexOf("zero_extend 56") < 0);

      // Part 0: bounds lemma (`base + 128 >= base && base + 128 <= cntTerm`).
      const pBound: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
      for (let i = 0; i < preAsserts.length; i++) pBound.push("(assert " + (preAsserts[i] as string) + ")");
      for (let i = 0; i < gprBoundCjs.length; i++) pBound.push("(assert " + (gprBoundCjs[i] as string) + ")");
      for (let i = 0; i < defs.length; i++) {
        const df = defs[i] as string;
        if (df.indexOf("(select ") >= 0 || df.indexOf("(ite tb_") >= 0 || df.indexOf("zero_extend 56") >= 0 || df.indexOf("ub_") >= 0) continue;
        pBound.push("(assert " + df + ")");
      }
      for (let i = 0; i < path.length; i++) {
        const pk = path[i] as string;
        if (pk.indexOf("(forall ") < 0 && pk.indexOf("(exists ") < 0) pBound.push("(assert " + pk + ")");
      }
      pBound.push("(assert (not " + boundLemma + "))");
      pBound.push("(check-sat)");
      parts.push(pBound);

      // Declare 128 64-bit indicator symbols `bit_0..127` = `(ite tb_k 1 0)`.
      const bitDecls: string[] = [];
      const bitDefs: string[] = [];
      for (let k = 0; k < 128; k++) {
        const bn = "bit_" + String(k);
        bitDecls.push("(declare-const " + bn + " (_ BitVec 64))");
        bitDefs.push("(= " + bn + " (ite " + (cmpIteLanes[k] as { tb: string }).tb + " #x0000000000000001 #x0000000000000000))");
      }

      // If `preInv` carries a stack-aware `mem_unchanged_all` (`fa_`), prove ONE pure `QF_BV`
      // lemma showing `[bReg, bReg + 128)` lies outside the private stack, so each 8-byte chunk `pm`
      // gets unconditional `(= (select sl_mem addr) (select s0_mem addr))` with zero `s0_rsp` arithmetic (~15 ms!).
      const unconditionalMemEq = new Map<string, string>();
      if (preInvFaForalls.length > 0 && baseArg.startsWith("(bvsub ") && baseArg.endsWith(")")) {
        const spB = baseArg.indexOf(" ", 7);
        if (spB > 7) {
          const bReg = baseArg.slice(7, spB).trim();
          const pReg = baseArg.slice(spB + 1, baseArg.length - 1).trim();
          const pf = preInvFaForalls[0] as { varName: string; body: string };
          const guardMatch = pf.body.match(/^\(=> (\(.+?\)) \(= \(select (\w+) fa_\d+\) \(select s0_mem fa_\d+\)\)\)$/);
          if (guardMatch !== null) {
            const rawGuard = guardMatch[1] as string;
            const slMemNm = guardMatch[2] as string;
            const skChunk = "sk_c128";
            const skAddr = "(bvadd " + bReg + " " + skChunk + ")";
            const guardAtSk = substSmtSymbol(rawGuard, pf.varName, skAddr);
            const bvDecls: string[] = [];
            for (let i = 0; i < headerDecls.length; i++) {
              const d = headerDecls[i] as string;
              if (d.indexOf("(Array ") >= 0 || d.indexOf("declare-fun fold_") >= 0) continue;
              bvDecls.push(d);
            }
            const pStackRange: string[] = ["(set-logic QF_BV)", ...bvDecls, "(declare-const " + skChunk + " (_ BitVec 64))"];
            for (let i = 0; i < preAsserts.length; i++) {
              const pa = preAsserts[i] as string;
              if (pa.indexOf("(select ") < 0 && pa.indexOf("_mem") < 0 && pa.indexOf("fold_") < 0 && pa.indexOf("extract") < 0 && pa.indexOf("bvmul") < 0) pStackRange.push("(assert " + pa + ")");
            }
            for (let i = 0; i < gprBoundCjs.length; i++) {
              const gb = gprBoundCjs[i] as string;
              if (gb.indexOf("(select ") < 0 && gb.indexOf("_mem") < 0 && gb.indexOf("fold_") < 0 && gb.indexOf("extract") < 0 && gb.indexOf("bvmul") < 0) pStackRange.push("(assert " + gb + ")");
            }
            pStackRange.push("(assert " + boundLemma + ")");
            pStackRange.push("(assert (not (=> (bvult " + skChunk + " #x0000000000000080) " + guardAtSk + ")))");
            pStackRange.push("(check-sat)");
            parts.push(pStackRange);
            // Map every `(select slMemNm ADDR)` occurring in `cmpIteLanes` to unconditional `(= (select slMemNm ADDR) (select s0_mem ADDR))`
            // (directly implied by `pStackRange` + `pf` via modus ponens, with zero `s0_rsp` arithmetic in `pm`).
            for (let k = 0; k < 128; k++) {
              const tb = (cmpIteLanes[k] as { tb: string }).tb;
              const tbDef = defBySym.get(tb);
              if (tbDef === undefined) continue;
              const selPfx = "(select " + slMemNm + " ";
              const sIdx = tbDef.indexOf(selPfx);
              if (sIdx >= 0) {
                const sEnd = findMatchingParenSmt(tbDef, sIdx);
                if (sEnd > sIdx + selPfx.length) {
                  const addr = tbDef.slice(sIdx + selPfx.length, sEnd).trim();
                  unconditionalMemEq.set(tb, "(= (select " + slMemNm + " " + addr + ") (select s0_mem " + addr + "))");
                }
              }
            }
            void pReg;
          }
        }
      }

      // Parts 1..16: 16 independent 8-byte fold chunks (`chk_m == sum(bit_{8m..8m+7}) == fold(base + 8m + 8) - fold(base + 8m)`).
      const chkDecls: string[] = [];
      const foldChunkLemmas: string[] = [];
      for (let m = 0; m < 16; m++) {
        const startOff = m * 8;
        const endOff = startOff + 8;
        const sArg = startOff === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(startOff) + ")";
        const eArg = "(bvadd " + baseArg + " " + bv64Int(endOff) + ")";
        const chkSym = "chk_" + String(m);
        chkDecls.push("(declare-const " + chkSym + " (_ BitVec 64))");
        let sum8 = "bit_" + String(startOff);
        for (let k = startOff + 1; k < endOff; k++) sum8 = "(bvadd " + sum8 + " bit_" + String(k) + ")";
        const chkEqBits = "(= " + chkSym + " " + sum8 + ")";
        const foldEqChk = "(= (" + info.fnName + " " + eArg + ") (bvadd (" + info.fnName + " " + sArg + ") " + chkSym + "))";
        foldChunkLemmas.push(foldEqChk);

        const pm: string[] = ["(set-logic QF_AUFBV)", ...headerDecls, chkDecls[m] as string, "(declare-const done_c (_ BitVec 64))"];
        for (let k = startOff; k < endOff; k++) pm.push(bitDecls[k] as string);
        const rwDone = (s: string): string => s.split(baseArg).join("done_c");
        pm.push("(assert " + info.baseAssert + ")");
        for (let i = 0; i < memEqCjs.length; i++) pm.push("(assert " + (memEqCjs[i] as string) + ")");
        pm.push("(assert " + rwDone(boundLemma) + ")");
        const addedAddrs = new Set<string>();
        for (let k = startOff; k < endOff; k++) {
          const tb = (cmpIteLanes[k] as { tb: string }).tb;
          const tbDef = defBySym.get(tb);
          if (tbDef !== undefined) {
            const addrMatches = tbDef.match(/\bt_\d+\b/g);
            if (addrMatches !== null) {
              for (let ai = 0; ai < addrMatches.length; ai++) {
                const an = addrMatches[ai] as string;
                if (!addedAddrs.has(an)) {
                  const ad = defBySym.get(an);
                  if (ad !== undefined) {
                    addedAddrs.add(an);
                    pm.push("(assert " + ad + ")");
                  }
                }
              }
            }
            pm.push("(assert " + tbDef + ")");
            const uEq = unconditionalMemEq.get(tb);
            if (uEq !== undefined) pm.push("(assert " + uEq + ")");
            else if (preInvFaForalls.length > 0) pushSelectInsts(pm, tbDef, preInvFaForalls);
          }
          pm.push("(assert " + (bitDefs[k] as string) + ")");
          const ak = k === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(k) + ")";
          let stepInst = substSmtSymbol(info.stepBody, info.stepIdx, ak);
          // Constant-fold `(bvadd (bvadd baseArg k) 1)` -> `(bvadd baseArg (k + 1))` so EUF congruence on `fold_0` fires syntactically!
          if (k > 0) {
            stepInst = stepInst.split("(bvadd " + ak + " #x0000000000000001)").join("(bvadd " + baseArg + " " + bv64Int(k + 1) + ")");
          }
          // Unconditional 64-bit ring identity: `p + ((base - p) + k) === base + k`,
          // and `base + k === (base + 32*b) + (k - 32*b)` so array addresses match syntactically in Z3!
          if (baseArg.startsWith("(bvsub ") && baseArg.endsWith(")")) {
            const sp = baseArg.indexOf(" ", 7);
            if (sp > 7) {
              const bReg = baseArg.slice(7, sp).trim();
              const pReg = baseArg.slice(sp + 1, baseArg.length - 1).trim();
              const targetAddr = k === 0 ? bReg : "(bvadd " + bReg + " " + bv64Int(k) + ")";
              stepInst = stepInst.split("(bvadd " + pReg + " " + ak + ")").join(targetAddr);
              const blk = Math.floor(k / 32) * 32;
              if (blk > 0) {
                const rem = k - blk;
                const blkPat = "(bvadd " + bReg + " " + bv64Int(blk) + ")";
                for (const [aSym, aDef] of defBySym) {
                  if (aDef === "(= " + aSym + " " + blkPat + ")") {
                    const viaBase = rem === 0 ? aSym : "(bvadd " + aSym + " " + bv64Int(rem) + ")";
                    stepInst = stepInst.split(targetAddr).join(viaBase);
                    break;
                  }
                }
              }
            }
          }
          pm.push("(assert " + rwDone(stepInst) + ")");
        }
        pm.push("(assert " + chkEqBits + ")");
        pm.push("(assert (not " + rwDone(foldEqChk) + "))");
        pm.push("(check-sat)");
        parts.push(pm);
      }

      // Parts 17..48: 32 independent per-lane byte-accumulator lemmas (proving zero 8-bit overflow and exact 64-bit delta).
      const laneLemmas: string[] = [];
      const laneBoundLemmas: string[] = [];
      for (let l = 0; l < 32; l++) {
        const subInfo = laneSubs[l] as { sym: string; a: string; b: string; def: string };
        const sum4 = "(bvadd (bvadd bit_" + String(l) + " bit_" + String(l + 32) + ") (bvadd bit_" + String(l + 64) + " bit_" + String(l + 96) + "))";
        const zNew = "((_ zero_extend 56) " + subInfo.sym + ")";
        const zOld = "((_ zero_extend 56) " + subInfo.a + ")";
        const lemEq = "(= " + zNew + " (bvadd " + zOld + " " + sum4 + "))";
        const lemBnd = "(bvule " + zNew + " (bvadd " + zOld + " #x0000000000000004))";
        laneLemmas.push(lemEq);
        laneBoundLemmas.push(lemBnd);

        const pl: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
        for (const k of [l, l + 32, l + 64, l + 96]) pl.push(bitDecls[k] as string);
        for (let i = 0; i < preAsserts.length; i++) pl.push("(assert " + (preAsserts[i] as string) + ")");
        for (let i = 0; i < gprBoundCjs.length; i++) pl.push("(assert " + (gprBoundCjs[i] as string) + ")");
        for (let i = 0; i < preInvCjs.length; i++) {
          const cj = preInvCjs[i] as string;
          if (cj.indexOf(subInfo.a + ")") >= 0 && cj.indexOf("fold_") < 0) pl.push("(assert " + cj + ")");
        }
        const needed = new Set<string>([subInfo.sym, subInfo.b]);
        const stack: string[] = [subInfo.b];
        while (stack.length > 0) {
          const cur = stack.pop() as string;
          const d = defBySym.get(cur);
          if (d === undefined) continue;
          const matches = d.match(/\bt_\d+\b/g);
          if (matches !== null) {
            for (let mi = 0; mi < matches.length; mi++) {
              const nm = matches[mi] as string;
              if (!needed.has(nm)) {
                needed.add(nm);
                stack.push(nm);
              }
            }
          }
        }
        for (let i = 0; i < defs.length; i++) {
          const df = defs[i] as string;
          const sp = df.indexOf(" ", 3);
          const nm = sp > 3 ? df.slice(3, sp) : "";
          if (needed.has(nm)) pl.push("(assert " + df + ")");
        }
        for (const k of [l, l + 32, l + 64, l + 96]) pl.push("(assert " + (bitDefs[k] as string) + ")");
        pl.push("(assert (not (and " + lemEq + " " + lemBnd + ")))");
        pl.push("(check-sat)");
        parts.push(pl);
      }

      // Parts 49..52: 4 independent 8-lane group-sum lemmas (`q = 0..3`) using fresh symbols `og_q` / `ng_q`:
      //   `ng_q == og_q + chk_q + chk_{4+q} + chk_{8+q} + chk_{12+q}`
      // Substituting `oldSum8 -> og_q` and `newSum8 -> ng_q` in `combBase` collapses all 64 byte additions
      // into 4 qword equations -> ~20 ms in Z3 instead of >15 s!
      const groupDecls: string[] = [];
      const groupLemmas: string[] = [];
      const oldSumExprs: string[] = [];
      const newSumExprs: string[] = [];
      for (let q = 0; q < 4; q++) {
        const startL = q * 8;
        let newSum8 = "((_ zero_extend 56) " + (laneSubs[startL] as { sym: string }).sym + ")";
        let oldSum8 = "((_ zero_extend 56) " + (laneSubs[startL] as { a: string }).a + ")";
        for (let k = 1; k < 8; k++) {
          newSum8 = "(bvadd " + newSum8 + " ((_ zero_extend 56) " + (laneSubs[startL + k] as { sym: string }).sym + "))";
          oldSum8 = "(bvadd " + oldSum8 + " ((_ zero_extend 56) " + (laneSubs[startL + k] as { a: string }).a + "))";
        }
        oldSumExprs.push(oldSum8);
        newSumExprs.push(newSum8);
        const og = "og_" + String(q);
        const ng = "ng_" + String(q);
        groupDecls.push("(declare-const " + og + " (_ BitVec 64))");
        groupDecls.push("(declare-const " + ng + " (_ BitVec 64))");
        const chkSum4 = "(bvadd (bvadd chk_" + String(q) + " chk_" + String(q + 4) + ") (bvadd chk_" + String(q + 8) + " chk_" + String(q + 12) + "))";
        groupLemmas.push("(= " + ng + " (bvadd " + og + " " + chkSum4 + "))");

        const pg: string[] = ["(set-logic QF_BV)"];
        for (let k = 0; k < 8; k++) {
          const si = laneSubs[startL + k] as { sym: string; a: string };
          pg.push("(declare-const " + si.sym + " (_ BitVec 8))");
          if (si.a !== "#x00") pg.push("(declare-const " + si.a + " (_ BitVec 8))");
        }
        for (const m of [q, q + 4, q + 8, q + 12]) {
          pg.push(chkDecls[m] as string);
          for (let k = 0; k < 8; k++) pg.push(bitDecls[m * 8 + k] as string);
        }
        for (let k = 0; k < 8; k++) pg.push("(assert " + (laneLemmas[startL + k] as string) + ")");
        for (const m of [q, q + 4, q + 8, q + 12]) {
          let s8 = "bit_" + String(m * 8);
          for (let k = 1; k < 8; k++) s8 = "(bvadd " + s8 + " bit_" + String(m * 8 + k) + ")";
          pg.push("(assert (= chk_" + String(m) + " " + s8 + "))");
        }
        pg.push("(assert (not (= " + newSum8 + " (bvadd " + oldSum8 + " " + chkSum4 + "))))");
        pg.push("(check-sat)");
        parts.push(pg);
      }

      // Final combining VCs: assume `boundLemma`, `foldChunkLemmas[0..15]`, `laneBoundLemmas[0..31]`, `groupLemmas[0..3]`!
      const dropSyms = new Set<string>();
      for (let k = 0; k < cmpIteLanes.length; k++) dropSyms.add((cmpIteLanes[k] as { sym: string }).sym);
      for (let l = 0; l < laneSubs.length; l++) dropSyms.add((laneSubs[l] as { sym: string }).sym);
      // Also drop only the 8-bit `vpaddb` intermediates feeding `laneSubs[l].b` (NEVER drop 64-bit `vpaddq` defs!).
      for (let l = 0; l < laneSubs.length; l++) {
        const stB: string[] = [(laneSubs[l] as { b: string }).b];
        while (stB.length > 0) {
          const cur = stB.pop() as string;
          if (dropSyms.has(cur)) continue;
          dropSyms.add(cur);
          const d = defBySym.get(cur);
          if (d !== undefined) {
            const ms = d.match(/\bt_\d+\b/g);
            if (ms !== null) for (let mi = 0; mi < ms.length; mi++) stB.push(ms[mi] as string);
          }
        }
      }
      const substGroups = (s: string): string => {
        let out = s;
        for (let q = 0; q < 4; q++) {
          out = out.split(oldSumExprs[q] as string).join("og_" + String(q));
          out = out.split(newSumExprs[q] as string).join("ng_" + String(q));
        }
        return out;
      };
      const combBase: string[] = ["(set-logic QF_AUFBV)", ...headerDecls, ...chkDecls, ...groupDecls];
      for (let i = 0; i < preAsserts.length; i++) combBase.push("(assert " + (preAsserts[i] as string) + ")");
      combBase.push("(assert " + info.baseAssert + ")");
      if (preInvQf !== null) combBase.push("(assert " + substGroups(preInvQf) + ")");
      combBase.push("(assert " + boundLemma + ")");
      for (let i = 0; i < defs.length; i++) {
        const df = defs[i] as string;
        const sp = df.indexOf(" ", 3);
        const nm = sp > 3 ? df.slice(3, sp) : "";
        if (dropSyms.has(nm) || (df.startsWith("(= tb_") && df.indexOf("(select ") >= 0)) continue;
        combBase.push("(assert " + substGroups(df) + ")");
      }
      for (let i = 0; i < pathQf.length; i++) {
        combBase.push("(assert " + substGroups(pathQf[i] as string) + ")");
      }
      pushSelectInsts(combBase, qfGoal + " " + defs.join(" "), allFaForalls);
      for (let m = 0; m < foldChunkLemmas.length; m++) combBase.push("(assert " + (foldChunkLemmas[m] as string) + ")");
      for (let l = 0; l < laneBoundLemmas.length; l++) combBase.push("(assert " + (laneBoundLemmas[l] as string) + ")");
      for (let q = 0; q < groupLemmas.length; q++) combBase.push("(assert " + (groupLemmas[q] as string) + ")");
      let nextPtrSub: string | null = null;
      if (baseArg.startsWith("(bvsub ") && baseArg.endsWith(")")) {
        const sp = baseArg.indexOf(" ", 7);
        if (sp > 7) {
          const bReg = baseArg.slice(7, sp).trim();
          const pReg = baseArg.slice(sp + 1, baseArg.length - 1).trim();
          for (const [aSym, aDef] of defBySym) {
            if (aDef === "(= " + aSym + " (bvadd " + bReg + " #x0000000000000080))") {
              nextPtrSub = "(bvsub " + aSym + " " + pReg + ")";
              break;
            }
          }
        }
      }
      for (let g = 0; g < qfGoalConjuncts.length; g++) {
        let cj = substGroups(qfGoalConjuncts[g] as string);
        if (nextPtrSub !== null) cj = cj.split(nextPtrSub).join(end128);
        parts.push([...combBase, "(assert (not " + cj + "))", "(check-sat)"]);
      }
      return parts;
    }
  }

  // 16-byte SSE2 `psadbw` + `pcmpeqb` step (2 x 8-byte chunks, each scaled by 255):
  if (psadSyms.length === 2 && foldInfos.length === 1) {
    const info = foldInfos[0] as FoldAxiomInfo;
    const callPfx = "(" + info.fnName + " ";
    const preArgs: string[] = [];
    if (preInv !== null) {
      let pos = 0;
      while (pos < preInv.length) {
        const idx = preInv.indexOf(callPfx, pos);
        if (idx < 0) break;
        const end = findMatchingParenSmt(preInv, idx);
        if (end < 0) break;
        const arg = preInv.slice(idx + callPfx.length, end).trim();
        if (arg.length > 0 && preArgs.indexOf(arg) < 0) preArgs.push(arg);
        pos = idx + callPfx.length;
      }
    }
    if (preArgs.length === 1) {
      const baseArg = preArgs[0] as string;
      const psadSet = new Set<string>(psadSyms);
      const parts: string[][] = [...frameParts];
      const lemmas: string[] = [];
      const end16 = "(bvadd " + baseArg + " #x0000000000000010)";
      const boundLemma = "(and (bvuge " + end16 + " " + baseArg + ") (bvule " + end16 + " " + info.cntTerm + "))";
      const pBound: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
      for (let i = 0; i < preAsserts.length; i++) pBound.push("(assert " + (preAsserts[i] as string) + ")");
      if (preInvQf !== null) pBound.push("(assert " + preInvQf + ")");
      for (let i = 0; i < defs.length; i++) {
        const df = defs[i] as string;
        if (df.indexOf("(select ") >= 0 || df.indexOf("(store ") >= 0 || df.indexOf("zero_extend 56") >= 0) continue;
        pBound.push("(assert " + df + ")");
      }
      for (let i = 0; i < pathQf.length; i++) pBound.push("(assert " + (pathQf[i] as string) + ")");
      pBound.push("(assert (not " + boundLemma + "))");
      pBound.push("(check-sat)");
      parts.push(pBound);

      // Extract target byte literal (e.g. `#x0a`) from `info.stepBody` for decoupled QF_BV + QF_AUFLIA chunk proofs.
      const stepByteMatch = /\(= \(select .+?\) (#x[0-9a-fA-F]{2})\)/.exec(info.stepBody);
      const stepByteLit = stepByteMatch !== null ? (stepByteMatch[1] as string) : null;
      const baseSubSp = baseArg.startsWith("(bvsub ") && baseArg.endsWith(")") ? baseArg.indexOf(" ", 7) : -1;
      const baseBReg = baseSubSp > 7 ? baseArg.slice(7, baseSubSp).trim() : null;
      const basePReg = baseSubSp > 7 ? baseArg.slice(baseSubSp + 1, baseArg.length - 1).trim() : null;
      const isLinearBv64Assert = (a: string): boolean =>
        a.indexOf("extract ") < 0 &&
        a.indexOf("bvshl ") < 0 &&
        a.indexOf("bvand ") < 0 &&
        a.indexOf("zero_extend ") < 0 &&
        a.indexOf("concat ") < 0 &&
        a.indexOf("(store ") < 0;

      for (let m = 0; m < 2; m++) {
        const cSym = psadSyms[m] as string;
        const cDef = psadDefs[m] as string;
        const startOff = m * 8;
        const endOff = startOff + 8;
        const sArg = startOff === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(startOff) + ")";
        const eArg = "(bvadd " + baseArg + " " + bv64Int(endOff) + ")";
        const diff = "(bvsub (" + info.fnName + " " + eArg + ") (" + info.fnName + " " + sArg + "))";
        const diffMul255 = "(bvsub (bvshl " + diff + " #x0000000000000008) " + diff + ")";
        const lemma = "(and (= " + cSym + " " + diffMul255 + ") (bvule " + diff + " #x0000000000000008))";
        lemmas.push(lemma);

        // Collect this chunk's 8 `(t_L, tb_K)` byte-compare lanes.
        const chunkTDefs: string[] = [];
        const chunkTbSyms: string[] = [];
        const chunkTbDefs: string[] = [];
        for (let i = 0; i < defs.length; i++) {
          const df = defs[i] as string;
          if (df.startsWith("(= t_") && df.indexOf("(ite tb_") >= 0) {
            const sp = df.indexOf(" ", 3);
            const tNm = sp > 3 ? df.slice(3, sp) : "";
            if (cDef.indexOf(tNm + ")") >= 0 || cDef.indexOf(tNm + " ") >= 0) {
              chunkTDefs.push(df);
              const tbIdx = df.indexOf("tb_");
              const tbEnd = df.indexOf(" ", tbIdx);
              if (tbIdx > 0 && tbEnd > tbIdx) {
                const tbNm = df.slice(tbIdx, tbEnd);
                chunkTbSyms.push(tbNm);
                for (let j = 0; j < defs.length; j++) {
                  const dj = defs[j] as string;
                  if (dj.startsWith("(= " + tbNm + " ")) {
                    chunkTbDefs.push(dj);
                    break;
                  }
                }
              }
            }
          }
        }

        // Fast sound 2-part split:
        //   Part A (pure QF_BV): proves `cSym == (psad_c << 8) - psad_c`, `psad_c <= 8`, and extracted mask bytes == `stepByteLit`.
        //   Part B (pure linear QF_AUFBV -> QF_AUFLIA): proves `psad_c == fold(eArg) - fold(sArg)` using `stepByteLit`.
        let splitDone = false;
        if (
          chunkTDefs.length === 8 &&
          chunkTbSyms.length === 8 &&
          chunkTbDefs.length === 8 &&
          stepByteLit !== null &&
          baseBReg !== null &&
          basePReg !== null
        ) {
          const targetSyms: string[] = [];
          const tbDefsConst: string[] = [];
          let allTbOk = true;
          for (let k = 0; k < 8; k++) {
            const tbd = chunkTbDefs[k] as string;
            const mTb = /^(\(= tb_\d+ \(= \(select .+\) )(t_\d+|#x[0-9a-fA-F]{2})(\)\))$/.exec(tbd);
            if (mTb === null) {
              allTbOk = false;
              break;
            }
            const rhs = mTb[2] as string;
            if (rhs !== stepByteLit && targetSyms.indexOf(rhs) < 0) targetSyms.push(rhs);
            tbDefsConst.push((mTb[1] as string) + stepByteLit + (mTb[3] as string));
          }
          if (allTbOk) {
            let sum1 = "(ite " + (chunkTbSyms[0] as string) + " #x0000000000000001 #x0000000000000000)";
            for (let k = 1; k < 8; k++) {
              sum1 = "(bvadd " + sum1 + " (ite " + (chunkTbSyms[k] as string) + " #x0000000000000001 #x0000000000000000))";
            }
            const pBv: string[] = ["(set-logic QF_BV)"];
            for (let i = 0; i < headerDecls.length; i++) {
              const hd = headerDecls[i] as string;
              if (hd.startsWith("(declare-const ") && hd.indexOf("(Array ") < 0) pBv.push(hd);
            }
            pBv.push("(declare-const psad_c (_ BitVec 64))");
            for (let i = 0; i < preAsserts.length; i++) {
              const pa = preAsserts[i] as string;
              if (pa.indexOf("(select ") < 0 && pa.indexOf("(store ") < 0 && pa.indexOf("fold_") < 0) {
                pBv.push("(assert " + pa + ")");
              }
            }
            for (let i = 0; i < defs.length; i++) {
              const df = defs[i] as string;
              if (df.indexOf("((_ extract ") >= 0 && df.indexOf("(select ") < 0 && df.indexOf("(store ") < 0) {
                pBv.push("(assert " + df + ")");
              }
            }
            for (let k = 0; k < 8; k++) pBv.push("(assert " + (chunkTDefs[k] as string) + ")");
            pBv.push("(assert " + cDef + ")");
            pBv.push("(assert (= psad_c " + sum1 + "))");
            const bvGoals: string[] = [
              "(= " + cSym + " (bvsub (bvshl psad_c #x0000000000000008) psad_c))",
              "(bvule psad_c #x0000000000000008)",
            ];
            for (let t = 0; t < targetSyms.length; t++) {
              bvGoals.push("(= " + (targetSyms[t] as string) + " " + stepByteLit + ")");
            }
            pBv.push("(assert (not (and " + bvGoals.join(" ") + ")))");
            pBv.push("(check-sat)");
            parts.push(pBv);

            const pLin: string[] = ["(set-logic QF_AUFBV)"];
            for (let i = 0; i < headerDecls.length; i++) {
              const hd = headerDecls[i] as string;
              if (hd.indexOf("(_ BitVec 32)") >= 0 || hd.indexOf("(_ BitVec 16)") >= 0) continue;
              pLin.push(hd);
            }
            pLin.push("(declare-const psad_c (_ BitVec 64))");
            for (let i = 0; i < preAsserts.length; i++) {
              const pa = preAsserts[i] as string;
              if (isLinearBv64Assert(pa)) pLin.push("(assert " + pa + ")");
            }
            pLin.push("(assert " + info.baseAssert + ")");
            if (preInvQf !== null) {
              const invCjs = splitTopAnds(preInvQf);
              for (let i = 0; i < invCjs.length; i++) {
                const cj = invCjs[i] as string;
                if (isLinearBv64Assert(cj)) pLin.push("(assert " + cj + ")");
              }
            }
            pLin.push("(assert " + boundLemma + ")");
            for (let k = 0; k < 8; k++) pLin.push("(assert " + (tbDefsConst[k] as string) + ")");
            pLin.push("(assert (= psad_c " + sum1 + "))");
            for (let k = startOff; k < endOff; k++) {
              const ak = k === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(k) + ")";
              const ak1Raw = "(bvadd " + ak + " #x0000000000000001)";
              const ak1Canon = "(bvadd " + baseArg + " " + bv64Int(k + 1) + ")";
              const addrCanon = k === 0 ? baseBReg : "(bvadd " + baseBReg + " " + bv64Int(k) + ")";
              let stepInst = substSmtSymbol(info.stepBody, info.stepIdx, ak);
              stepInst = stepInst.split(ak1Raw).join(ak1Canon);
              stepInst = stepInst.split("(bvadd " + basePReg + " " + ak + ")").join(addrCanon);
              pLin.push("(assert " + stepInst + ")");
              for (let fi = 0; fi < preInvFaForalls.length; fi++) {
                const pf = preInvFaForalls[fi] as { varName: string; body: string };
                pLin.push("(assert " + substSmtSymbol(pf.body, pf.varName, addrCanon) + ")");
              }
            }
            pLin.push("(assert (not (= psad_c " + diff + ")))");
            pLin.push("(check-sat)");
            parts.push(pLin);
            splitDone = true;
          }
        }

        if (!splitDone) {
          const pm: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
          for (let i = 0; i < preAsserts.length; i++) pm.push("(assert " + (preAsserts[i] as string) + ")");
          pm.push("(assert " + info.baseAssert + ")");
          if (preInvQf !== null) pm.push("(assert " + preInvQf + ")");
          pm.push("(assert " + boundLemma + ")");
          for (let i = 0; i < defs.length; i++) {
            const df = defs[i] as string;
            if (df === cDef || (df.indexOf("((_ extract ") >= 0 && df.indexOf("(store ") < 0)) {
              pm.push("(assert " + df + ")");
            } else if (df.startsWith("(= t_") && df.indexOf("(ite tb_") >= 0) {
              const sp = df.indexOf(" ", 3);
              const tNm = sp > 3 ? df.slice(3, sp) : "";
              if (cDef.indexOf(tNm + ")") >= 0 || cDef.indexOf(tNm + " ") >= 0) {
                pm.push("(assert " + df + ")");
              }
            } else if (df.startsWith("(= tb_")) {
              const sp = df.indexOf(" ", 3);
              const tbNm = sp > 3 ? df.slice(3, sp) : "";
              for (let j = 0; j < defs.length; j++) {
                const dj = defs[j] as string;
                if (dj.startsWith("(= t_") && dj.indexOf("(ite " + tbNm + " ") >= 0) {
                  const sp2 = dj.indexOf(" ", 3);
                  const tNm = sp2 > 3 ? dj.slice(3, sp2) : "";
                  if (cDef.indexOf(tNm + ")") >= 0 || cDef.indexOf(tNm + " ") >= 0) {
                    pm.push("(assert " + df + ")");
                    if (preInvFaForalls.length > 0) pushSelectInsts(pm, df, preInvFaForalls);
                    break;
                  }
                }
              }
            }
          }
          for (let k = startOff; k < endOff; k++) {
            const ak = k === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(k) + ")";
            pm.push("(assert " + substSmtSymbol(info.stepBody, info.stepIdx, ak) + ")");
          }
          pm.push("(assert (not " + lemma + "))");
          pm.push("(check-sat)");
          parts.push(pm);
        }
      }

      const combBase: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
      for (let i = 0; i < preAsserts.length; i++) combBase.push("(assert " + (preAsserts[i] as string) + ")");
      combBase.push("(assert " + info.baseAssert + ")");
      if (preInvQf !== null) combBase.push("(assert " + preInvQf + ")");
      combBase.push("(assert " + boundLemma + ")");
      for (let i = 0; i < defs.length; i++) {
        const df = defs[i] as string;
        const sp = df.indexOf(" ", 3);
        const nm = sp > 3 ? df.slice(3, sp) : "";
        if (psadSet.has(nm) || df.indexOf("(ite tb_") >= 0) continue;
        combBase.push("(assert " + df + ")");
      }
      for (let i = 0; i < pathQf.length; i++) combBase.push("(assert " + (pathQf[i] as string) + ")");
      pushSelectInsts(combBase, qfGoal + " " + defs.join(" "), allFaForalls);
      for (let m = 0; m < lemmas.length; m++) combBase.push("(assert " + (lemmas[m] as string) + ")");
      // If the exit path divides `lo` by constant 255 (`(bvule q #x0101010101010101)`), decouple the
      // Euclidean division identity (`lo == (K<<8) - K && K < 2^56 => q == K`, ~900 ms in pure QF_BV)
      // from the memory-store postconditions (~120 ms) via two sound intermediate lemmas.
      let divQ: string | null = null;
      let divR: string | null = null;
      let divLo: string | null = null;
      let divEqAssert: string | null = null;
      let divNoWrapAssert: string | null = null;
      for (let i = 0; i < path.length; i++) {
        const p = path[i] as string;
        if (p.startsWith("(bvule ") && p.endsWith(" #x0101010101010101)")) {
          divQ = p.slice(7, p.length - " #x0101010101010101)".length).trim();
        } else if (p.startsWith("(bvult ") && p.endsWith(" #x00000000000000ff)")) {
          divR = p.slice(7, p.length - " #x00000000000000ff)".length).trim();
        } else if (p.startsWith("(bvuge (bvadd (bvsub (bvshl ")) {
          divNoWrapAssert = p;
        } else if (p.startsWith("(= ") && p.indexOf("(bvadd (bvsub (bvshl ") >= 0) {
          const sp = p.indexOf(" ", 3);
          if (sp > 3) {
            divLo = p.slice(3, sp).trim();
            divEqAssert = p;
          }
        }
      }
      if (divQ !== null && divR !== null && divLo !== null && divEqAssert !== null && divNoWrapAssert !== null) {
        const kTerm = "(" + info.fnName + " " + end16 + ")";
        const kMul255 = "(bvsub (bvshl " + kTerm + " #x0000000000000008) " + kTerm + ")";
        const loLemma = "(and (= " + divLo + " " + kMul255 + ") (bvule " + kTerm + " #x00ffffffffffffff))";
        parts.push([...combBase, "(assert (not " + loLemma + "))", "(check-sat)"]);
        // Pure QF_BV Euclidean cancellation lemma (~900 ms): `lo == 255*K && K < 2^56 && lo == 255*q + r && r < 255 => q == K`
        const mkDivImp = (qV: string, rV: string, kV: string): string =>
          "(=> (and (bvule " +
          kV +
          " #x00ffffffffffffff) (bvule " +
          qV +
          " #x0101010101010101) (bvult " +
          rV +
          " #x00000000000000ff) (bvuge (bvadd (bvsub (bvshl " +
          qV +
          " #x0000000000000008) " +
          qV +
          ") " +
          rV +
          ") (bvsub (bvshl " +
          qV +
          " #x0000000000000008) " +
          qV +
          ")) (= (bvsub (bvshl " +
          kV +
          " #x0000000000000008) " +
          kV +
          ") (bvadd (bvsub (bvshl " +
          qV +
          " #x0000000000000008) " +
          qV +
          ") " +
          rV +
          "))) (= " +
          qV +
          " " +
          kV +
          "))";
        const pDiv: string[] = [
          "(set-logic QF_BV)",
          "(declare-const q_d (_ BitVec 64))",
          "(declare-const r_d (_ BitVec 64))",
          "(declare-const k_d (_ BitVec 64))",
          "(assert (not " + mkDivImp("q_d", "r_d", "k_d") + "))",
          "(check-sat)",
        ];
        parts.push(pDiv);
        combBase.push("(assert " + loLemma + ")");
        combBase.push("(assert " + mkDivImp(divQ, divR, kTerm) + ")");
      }
      for (let g = 0; g < qfGoalConjuncts.length; g++) {
        const cj = qfGoalConjuncts[g] as string;
        if (cj.indexOf("s0_rsp") >= 0 && cj.indexOf("fold_") < 0 && cj.indexOf("(select ") >= 0) {
          // Return-address byte preservation check: drop unrelated SIMD/div/fold assertions so Z3
          // collapses the store chain in milliseconds!
          const retPart: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
          for (let i = 0; i < preAsserts.length; i++) retPart.push("(assert " + (preAsserts[i] as string) + ")");
          for (let i = 0; i < defs.length; i++) {
            const df = defs[i] as string;
            if (df.indexOf("(store ") >= 0 || (df.indexOf("s0_r15") >= 0 && df.indexOf("(select ") < 0)) {
              retPart.push("(assert " + df + ")");
            }
          }
          pushSelectInsts(retPart, cj, allFaForalls);
          retPart.push("(assert (not " + cj + "))");
          retPart.push("(check-sat)");
          parts.push(retPart);
        } else {
          parts.push([...combBase, "(assert (not " + cj + "))", "(check-sat)"]);
        }
      }
      return parts;
    }
  }

  // If this is a 64-byte popcnt + single fold step (`fold_0(base + 64) == fold_0(base) + (c_0 + ... + c_7)`),
  // discharge via 8 independent 8-byte chunk lemmas + 1 combining VC (each ~30 ms in Z3!).
  if (chunkSyms.length === 8 && foldInfos.length === 1) {
    const info = foldInfos[0] as FoldAxiomInfo;
    const callPfx = "(" + info.fnName + " ";
    const preArgs: string[] = [];
    if (preInv !== null) {
      let pos = 0;
      while (pos < preInv.length) {
        const idx = preInv.indexOf(callPfx, pos);
        if (idx < 0) break;
        const end = findMatchingParenSmt(preInv, idx);
        if (end < 0) break;
        const arg = preInv.slice(idx + callPfx.length, end).trim();
        if (arg.length > 0 && preArgs.indexOf(arg) < 0) preArgs.push(arg);
        pos = idx + callPfx.length;
      }
    }
    if (preArgs.length === 1) {
      const baseArg = preArgs[0] as string;
      const chunkSet = new Set<string>(chunkSyms);
      const parts: string[][] = [];
      const lemmas: string[] = [];

      // Part 0 (bounds lemma): prove `baseArg + 64` does not wrap and `baseArg + 64 <= cntTerm`.
      const end64 = "(bvadd " + baseArg + " #x0000000000000040)";
      const boundLemma = "(and (bvuge " + end64 + " " + baseArg + ") (bvule " + end64 + " " + info.cntTerm + "))";
      const pBound: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
      for (let i = 0; i < preAsserts.length; i++) pBound.push("(assert " + (preAsserts[i] as string) + ")");
      if (preInv !== null) pBound.push("(assert " + preInv + ")");
      for (let i = 0; i < defs.length; i++) {
        const df = defs[i] as string;
        if (df.indexOf("(forall ") >= 0 || df.indexOf("(exists ") >= 0 || df.indexOf("(select ") >= 0 || df.indexOf("(ite tb_") >= 0) continue;
        pBound.push("(assert " + df + ")");
      }
      for (let i = 0; i < path.length; i++) pBound.push("(assert " + (path[i] as string) + ")");
      pBound.push("(assert (not " + boundLemma + "))");
      pBound.push("(check-sat)");
      parts.push(pBound);

      // Parts 1..8: 8 independent 8-byte fold chunks using proved `boundLemma`.
      for (let m = 0; m < 8; m++) {
        const cSym = chunkSyms[m] as string;
        const cDef = chunkDefs[m] as string;
        const startOff = m * 8;
        const endOff = startOff + 8;
        const sArg = startOff === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(startOff) + ")";
        const eArg = "(bvadd " + baseArg + " " + bv64Int(endOff) + ")";
        const lemma = "(and (= (" + info.fnName + " " + eArg + ") (bvadd (" + info.fnName + " " + sArg + ") " + cSym + ")) (bvule " + cSym + " #x0000000000000008))";
        lemmas.push(lemma);

        const pm: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
        for (let i = 0; i < preAsserts.length; i++) pm.push("(assert " + (preAsserts[i] as string) + ")");
        pm.push("(assert " + info.baseAssert + ")");
        if (preInv !== null) pm.push("(assert " + preInv + ")");
        pm.push("(assert " + boundLemma + ")");
        for (let i = 0; i < defs.length; i++) {
          const df = defs[i] as string;
          if (df.indexOf("(forall ") >= 0 || df.indexOf("(exists ") >= 0) continue;
          if (df === cDef) {
            pm.push("(assert " + df + ")");
          } else if (df.startsWith("(= tb_")) {
            const sp = df.indexOf(" ", 3);
            const tbName = sp > 3 ? df.slice(3, sp) : "";
            if (cDef.indexOf(tbName + " ") >= 0 || cDef.indexOf(tbName + ")") >= 0) {
              pm.push("(assert " + df + ")");
            }
          }
        }
        for (let k = startOff; k < endOff; k++) {
          const ak = k === 0 ? baseArg : "(bvadd " + baseArg + " " + bv64Int(k) + ")";
          pm.push("(assert " + substSmtSymbol(info.stepBody, info.stepIdx, ak) + ")");
        }
        pm.push("(assert (not " + lemma + "))");
        pm.push("(check-sat)");
        parts.push(pm);
      }

      // Final combining VCs: assume `boundLemma` and `lemmas[0..7]` -> prove each conjunct of `goal`!
      const combBase: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
      for (let i = 0; i < preAsserts.length; i++) combBase.push("(assert " + (preAsserts[i] as string) + ")");
      combBase.push("(assert " + info.baseAssert + ")");
      if (preInv !== null) combBase.push("(assert " + preInv + ")");
      combBase.push("(assert " + boundLemma + ")");
      for (let i = 0; i < defs.length; i++) {
        const df = defs[i] as string;
        if (df.indexOf("(forall ") >= 0 || df.indexOf("(exists ") >= 0) continue;
        const sp = df.indexOf(" ", 3);
        const nm = sp > 3 ? df.slice(3, sp) : "";
        if (chunkSet.has(nm) || df.indexOf("(select ") >= 0) continue;
        combBase.push("(assert " + df + ")");
      }
      for (let i = 0; i < pathQf.length; i++) combBase.push("(assert " + (pathQf[i] as string) + ")");
      pushSelectInsts(combBase, qfGoal + " " + defs.join(" "), allFaForalls);
      for (let m = 0; m < lemmas.length; m++) combBase.push("(assert " + (lemmas[m] as string) + ")");
      for (let g = 0; g < qfGoalConjuncts.length; g++) {
        parts.push([...combBase, "(assert (not " + (qfGoalConjuncts[g] as string) + "))", "(check-sat)"]);
      }
      return [...frameParts, ...parts];
    }
  }

  const lines: string[] = [];
  let totalChars = 0;
  const pushBounded = (line: string): boolean => {
    totalChars += line.length + 1;
    if (totalChars > MAX_VC_CHARS) return false;
    lines.push(line);
    return true;
  };
  const useQfSplit = frameParts.length > 0 || allFaForalls.length > 0;
  if (useQfSplit && !pushBounded("(set-logic QF_AUFBV)")) return null;
  for (let i = 0; i < headerDecls.length; i++) {
    if (!pushBounded(headerDecls[i] as string)) return null;
  }
  for (let i = 0; i < preAsserts.length; i++) {
    if (!pushBounded("(assert " + (preAsserts[i] as string) + ")")) return null;
  }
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
  if (useQfSplit) {
    if (qfGoalConjuncts.length === 0) return frameParts.length > 0 ? frameParts : null;
    const outParts: string[][] = [...frameParts];
    for (let g = 0; g < qfGoalConjuncts.length; g++) {
      const cj = qfGoalConjuncts[g] as string;
      const part: string[] = [...lines];
      if (preInvQf !== null) part.push("(assert " + preInvQf + ")");
      for (let i = 0; i < defs.length; i++) part.push("(assert " + (defs[i] as string) + ")");
      for (let i = 0; i < pathQf.length; i++) part.push("(assert " + (pathQf[i] as string) + ")");
      pushSelectInsts(part, cj + " " + defs.join(" "), allFaForalls);
      part.push("(assert (not " + cj + "))");
      part.push("(check-sat)");
      outParts.push(part);
    }
    return outParts;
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
  return [lines];
}

function parseQuantBv64At(s: string, startIdx: number): { kind: "forall" | "exists"; varName: string; body: string; endIdx: number } | null {
  const isForall = s.startsWith("(forall ((", startIdx);
  const isExists = !isForall && s.startsWith("(exists ((", startIdx);
  if (!isForall && !isExists) return null;
  const pfxLen = 10;
  const endIdx = findMatchingParenSmt(s, startIdx);
  if (endIdx < 0) return null;
  const varStart = startIdx + pfxLen;
  const spIdx = s.indexOf(" ", varStart);
  if (spIdx < 0 || spIdx > endIdx) return null;
  const varName = s.slice(varStart, spIdx);
  const sortPart = " (_ BitVec 64))) ";
  if (!s.startsWith(sortPart, spIdx)) return null;
  const body = s.slice(spIdx + sortPart.length, endIdx);
  if (body.indexOf("(forall ") >= 0 || body.indexOf("(exists ") >= 0) return null;
  return { kind: isForall ? "forall" : "exists", varName, body, endIdx };
}

function parseForallBv64At(s: string, startIdx: number): { varName: string; body: string; endIdx: number } | null {
  const q = parseQuantBv64At(s, startIdx);
  return q !== null && q.kind === "forall" ? { varName: q.varName, body: q.body, endIdx: q.endIdx } : null;
}

function collectGroundWitnessOffsets(ssaDefs: readonly SsaDef[], ptrBases: readonly string[]): string[] {
  const addrs: string[] = [];
  const seenAddr = new Set<string>();
  for (let i = 0; i < ssaDefs.length; i++) {
    const def = (ssaDefs[i] as SsaDef).def;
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

/**
 * Sound ∀-introduction + ∀-elimination `QF_ABV` weakening for quantified memory-scan VCs
 * (when no fold axioms are present). Every hypothesis replacement weakens `H` (`H => H_weak`),
 * so `unsat` on the returned lines guarantees `unsat` on the full quantified VC.
 */
function extractBvAddBase(expr: string, varName: string): string | null {
  const needle = " " + varName + ")";
  const idx = expr.indexOf(needle);
  if (idx < 0) return null;
  const open = expr.lastIndexOf("(bvadd ", idx);
  if (open < 0) return null;
  return expr.slice(open + 7, idx).trim();
}

function substRangeVar(body: string, varName: string, rangeBase: string, primaryPtr: string, sk: string): string {
  // Exact 64-bit modular identities:
  //   `(bvadd rangeBase (bvsub (bvadd primaryPtr sk) rangeBase)) == (bvadd primaryPtr sk)`
  //   `(bvsub (bvadd primaryPtr sk) rangeBase) == (bvsub sk (bvsub rangeBase primaryPtr))`
  // Sharing `(bvsub rangeBase primaryPtr)` eliminates a redundant 64-bit carry chain in Z3.
  const targetAddr = "(bvadd " + primaryPtr + " " + sk + ")";
  const addPat = "(bvadd " + rangeBase + " " + varName + ")";
  const withAddr = body.split(addPat).join(targetAddr);
  const mapped = "(bvsub " + sk + " (bvsub " + rangeBase + " " + primaryPtr + "))";
  return substSmtSymbol(withAddr, varName, mapped);
}

function buildQuantQfWeakeningLines(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  preInv: string | null,
  liveSsa: readonly SsaDef[],
  path: readonly string[],
  goal: string,
  ptrBases: readonly string[],
): string[][] | null {
  // Split top-level `(and c1 c2 ... cn)` goals FIRST so goals combining `mem_unchanged_all`/
  // `frame_outside` (one `forall`) with a scan `forall`/`exists` (a second `forall`) each
  // discharge independently as single-quantifier `QF_ABV` sub-VCs — and prune `liveSsa`
  // per conjunct so pure-GPR conjuncts don't carry unrelated array/store SSA definitions!
  const topConjuncts = splitTopAnds(goal);
  const hasBsfInPath = path.some((p) => p.startsWith("(=> (not tb_") && p.indexOf("(forall ((bf_") >= 0);
  const expandedConjuncts: string[] = [];
  for (let i = 0; i < topConjuncts.length; i++) {
    const cj = topConjuncts[i] as string;
    if (cj.startsWith("(or ") && cj.endsWith(")") && cj.indexOf("(exists ((") < 0) {
      const inner = cj.slice(4, cj.length - 1).trim();
      const d1End = inner.startsWith("(") ? findMatchingParenSmt(inner, 0) : inner.indexOf(" ") - 1;
      if (d1End > 0 && d1End + 1 < inner.length) {
        const d1 = inner.slice(0, d1End + 1).trim();
        const d2 = inner.slice(d1End + 1).trim();
        const d2End = d2.startsWith("(") ? findMatchingParenSmt(d2, 0) : d2.length - 1;
        if (d2.length > 0 && d2End === d2.length - 1 && d1.indexOf("(select ") < 0 && d2.indexOf("(select ") >= 0) {
          if (hasBsfInPath) {
            const sub = splitTopAnds(d2);
            for (let s = 0; s < sub.length; s++) expandedConjuncts.push(sub[s] as string);
            continue;
          }
        }
      }
    }
    expandedConjuncts.push(cj);
  }
  if (expandedConjuncts.length > 1 || expandedConjuncts[0] !== goal || (expandedConjuncts.length === 1 && (expandedConjuncts[0] as string).startsWith("(ite (exists (("))) {
    const allParts: string[][] = [];
    for (let i = 0; i < expandedConjuncts.length; i++) {
      const cj = expandedConjuncts[i] as string;
      // Exact equivalence: `(ite (exists ((v BV64)) P(v)) T E)` <=> `(forall ew. P(ew) => T) /\ ((forall v. !P(v)) => E)`.
      // Discharging both branches in pure `QF_ABV` eliminates Z3 MBQI timeouts on `core/memchr` (~100x faster).
      if (cj.startsWith("(ite (exists ((") && cj.endsWith(")")) {
        const exStart = 5;
        const parsedEx = parseQuantBv64At(cj, exStart);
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
                const tCj = thenConjuncts[t] as string;
                const tPath = [...path, exHyp];
                const tSsa = pruneReachableSsa(liveSsa, [...tPath, tCj]);
                const subT = buildSingleGoalQfLines([...headerDecls, "(declare-const " + ew + " (_ BitVec 64))"], preAsserts, preInv, tSsa, tPath, tCj, ptrBases);
                if (subT === null) { iteOk = false; break; }
                for (let j = 0; j < subT.length; j++) allParts.push(subT[j] as string[]);
              }
              if (iteOk) {
                const negExHyp = "(forall ((" + parsedEx.varName + " (_ BitVec 64))) (not " + parsedEx.body + "))";
                const ePath = [...path, negExHyp];
                const eSsa = pruneReachableSsa(liveSsa, [...ePath, elseExpr]);
                const subE = buildSingleGoalQfLines(headerDecls, preAsserts, preInv, eSsa, ePath, elseExpr, ptrBases);
                if (subE !== null) {
                  for (let j = 0; j < subE.length; j++) allParts.push(subE[j] as string[]);
                  continue;
                }
              }
              return null;
            }
          }
        }
      }
      const cjSsa = pruneReachableSsa(liveSsa, [...path, cj]);
      const sub = buildSingleGoalQfLines(headerDecls, preAsserts, preInv, cjSsa, path, cj, ptrBases);
      if (sub === null) return null;
      for (let j = 0; j < sub.length; j++) allParts.push(sub[j] as string[]);
    }
    return allParts;
  }
  return buildSingleGoalQfLines(headerDecls, preAsserts, preInv, liveSsa, path, goal, ptrBases);
}

function buildSingleGoalQfLines(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  preInv: string | null,
  liveSsa: readonly SsaDef[],
  path: readonly string[],
  goal: string,
  ptrBases: readonly string[],
): string[][] | null {
  const hasGoalForall = goal.indexOf("(forall ((") >= 0;
  const hasGoalExists = goal.indexOf("(exists ((") >= 0;
  for (let i = 0; i < preAsserts.length; i++) {
    const a = preAsserts[i] as string;
    if (a.indexOf("(forall ") >= 0 || a.indexOf("(exists ") >= 0) return null;
  }

  const hypForalls: { varName: string; body: string }[] = [];
  let preInvQf: string | null = null;
  if (preInv !== null) {
    // Soundness (Finding 1): ONLY extract `(forall ...)` from strictly positive top-level conjuncts
    // of `preInv`. Replacing a `(forall ...)` under `(not ...)`, `(=> ...)`, `(or ...)`, `(ite ...)`,
    // or `(= ...)` with `true` would turn a true hypothesis into `false` (vacuous `unsat`).
    const preParts = splitTopAnds(preInv);
    const keptPreParts: string[] = [];
    for (let i = 0; i < preParts.length; i++) {
      const part = preParts[i] as string;
      if (part.indexOf("(exists ") >= 0) return null;
      if (part.indexOf("(forall ") < 0) {
        keptPreParts.push(part);
        continue;
      }
      if (!part.startsWith("(forall ((")) return null;
      const parsed = parseForallBv64At(part, 0);
      if (parsed === null || parsed.endIdx !== part.length - 1) return null;
      if (parsed.body.indexOf("(forall ") >= 0 || parsed.body.indexOf("(exists ") >= 0) return null;
      hypForalls.push({ varName: parsed.varName, body: parsed.body });
    }
    preInvQf = keptPreParts.length === 0 ? "true" : keptPreParts.length === 1 ? (keptPreParts[0] as string) : "(and " + keptPreParts.join(" ") + ")";
  }

  const sk = "sk_0";
  const primaryPtr = ptrBases.length > 0 ? (ptrBases[0] as string) : null;
  const extraDecls: string[] = [];
  const extraAsserts: string[] = [];
  const witnesses = collectGroundWitnessOffsets(liveSsa, ptrBases);
  let nextHitId = 0;

  // Determine signed polarities of `tb_N` booleans asserted directly in `path` (`tb_N` / `(not (not tb_N))` = true, `(not tb_N)` = false).
  const pathBoolTrue = new Set<string>();
  const pathBoolFalse = new Set<string>();
  for (let i = 0; i < path.length; i++) {
    const p = path[i] as string;
    if (p.startsWith("tb_")) pathBoolTrue.add(p);
    else if (p.startsWith("(not (not tb_") && p.endsWith("))")) pathBoolTrue.add(p.slice(10, p.length - 2));
    else if (p.startsWith("(not tb_") && p.endsWith(")")) pathBoolFalse.add(p.slice(5, p.length - 1));
  }

  // Soundly eliminate any `forall` inside `liveSsa` (range-summary `vr_N` on `test`/`kortestq`/`kmovq`):
  // - If `sym` is known `true` on `path`: weaken `(= sym (forall vr. B))` to `(= sym B[(p + sk) - addr])` (∀-elim).
  // - If `sym` is known `false` on `path`: Skolemize `not (forall vr. B)` to fresh witness `wh_N` with `not B[wh_N]`, adding `addr + wh_N - p` to `witnesses`!
  const ssaQf: SsaDef[] = [];
  let hasUnbranchedBsf = false;
  for (let i = 0; i < path.length; i++) {
    const m = (path[i] as string).match(/^\(=> \(not (tb_\d+)\) /);
    if (m !== null && !pathBoolFalse.has(m[1] as string)) {
      hasUnbranchedBsf = true;
      break;
    }
  }
  const hasIteExistsHyp = headerDecls.some((hd) => hd.startsWith("(declare-const ew_")) || path.some((pq) => pq.startsWith("(forall ((qv_"));
  const pureGprGoal = !hasIteExistsHyp && !hasUnbranchedBsf && !hasGoalForall && !hasGoalExists && goal.indexOf("(select ") < 0 && goal.indexOf("(store ") < 0 && goal.indexOf("_mem") < 0;
  const resolveRangeDisp = (rangeBase: string): { bPtr: string; dispHex: string | null } | null => {
    if (!rangeBase.startsWith("t_")) return null;
    const rd = liveSsa.find((d) => d.sym === rangeBase);
    if (rd === undefined) return null;
    const m2 = rd.def.match(/^\(= t_\d+ \(bvadd \(bvadd (\w+) (\w+)\) (#x[0-9a-f]{16})\)\)$/);
    if (m2 !== null) return { bPtr: m2[1] as string, dispHex: m2[3] as string };
    const m1 = rd.def.match(/^\(= t_\d+ \(bvadd (\w+) (\w+)\)\)$/);
    if (m1 !== null && !(m1[2] as string).startsWith("#x")) return { bPtr: m1[1] as string, dispHex: null };
    return null;
  };
  const substRangeVarForLiveSsa = (body: string, varName: string, rangeBase: string, targetPtr: string, skSym: string): string => {
    const info = resolveRangeDisp(rangeBase);
    if (info !== null) {
      const baseOff = "(bvsub " + info.bPtr + " " + targetPtr + ")";
      const mapped = info.dispHex !== null
        ? "(bvsub " + skSym + " (bvadd " + baseOff + " " + info.dispHex + "))"
        : "(bvsub " + skSym + " " + baseOff + ")";
      return substSmtSymbol(body, varName, mapped);
    }
    return substRangeVar(body, varName, rangeBase, targetPtr, skSym);
  };
  const falseRangeHits: Array<{ wh: string; bPtr: string; dispHex: string | null }> = [];
  const trueRangeForalls: Array<{ sym: string; varName: string; body: string; bPtr: string; dispHex: string | null }> = [];
  const unbranchedRangeForalls: Array<{ sym: string; decl: string; varName: string; body: string; bPtr: string; dispHex: string | null }> = [];

  for (let i = 0; i < liveSsa.length; i++) {
    const sd = liveSsa[i] as SsaDef;
    const fIdx = sd.def.indexOf("(forall ((");
    if (fIdx < 0) {
      ssaQf.push(sd);
      continue;
    }
    if (pureGprGoal) {
      // If `sd.sym` is referenced as `(not sd.sym)` by a `bsf` guard in `path`, keep `(= sd.sym false)` when known false in path.
      if (pathBoolFalse.has(sd.sym)) {
        ssaQf.push({ sym: sd.sym, decl: sd.decl, def: "(= " + sd.sym + " false)" });
      }
      continue;
    }
    const parsed = parseForallBv64At(sd.def, fIdx);
    if (parsed === null) return null;
    const rangeBase = extractBvAddBase(parsed.body, parsed.varName);
    if (pathBoolTrue.has(sd.sym) && primaryPtr !== null && rangeBase !== null) {
      if (hasGoalForall || hasGoalExists) {
        const inst = substRangeVarForLiveSsa(parsed.body, parsed.varName, rangeBase, primaryPtr, sk);
        ssaQf.push({ sym: sd.sym, decl: sd.decl, def: sd.def.slice(0, fIdx) + inst + sd.def.slice(parsed.endIdx + 1) });
      }
      const rInfo = resolveRangeDisp(rangeBase);
      if (rInfo !== null) {
        trueRangeForalls.push({ sym: sd.sym, varName: parsed.varName, body: parsed.body, bPtr: rInfo.bPtr, dispHex: rInfo.dispHex });
      }
    } else if (pathBoolFalse.has(sd.sym) && primaryPtr !== null && rangeBase !== null) {
      // Skip emitting an extra `wh_N` witness if `bsf` already introduced an exact hit witness `ub_M` on this path,
      // OR on quantifier-free goals with no `exists` and no unbranched `bsf` target.
      let hasBsfWitness = false;
      for (let p = 0; p < path.length; p++) {
        if ((path[p] as string).startsWith("(=> (not " + sd.sym + ") ")) {
          hasBsfWitness = true;
          break;
        }
      }
      if (!hasBsfWitness && (hasGoalExists || hasUnbranchedBsf)) {
        const wh = "wh_" + String(nextHitId);
        nextHitId += 1;
        extraDecls.push("(declare-const " + wh + " (_ BitVec 64))");
        const negInst = "(not " + substSmtSymbol(parsed.body, parsed.varName, wh) + ")";
        extraAsserts.push(negInst);
        witnesses.unshift(wh);
        witnesses.push("(bvsub (bvadd " + rangeBase + " " + wh + ") " + primaryPtr + ")");
        const rInfo = resolveRangeDisp(rangeBase);
        if (rInfo !== null) falseRangeHits.push({ wh, bPtr: rInfo.bPtr, dispHex: rInfo.dispHex });
      }
      ssaQf.push({ sym: sd.sym, decl: sd.decl, def: "(= " + sd.sym + " false)" });
    } else if (sd.def.startsWith("(= (= " + sd.sym + " #x0000000000000000) ") && primaryPtr !== null && rangeBase !== null) {
      // `kmovq` zero-equivalence `(= (= rdx 0) (forall vr. B))`: split by witness `wh` + ∀-elim at `sk`!
      const wh = "wh_" + String(nextHitId);
      nextHitId += 1;
      extraDecls.push("(declare-const " + wh + " (_ BitVec 64))");
      const mapped = "(bvsub (bvadd " + primaryPtr + " " + sk + ") " + rangeBase + ")";
      const instSk = substSmtSymbol(parsed.body, parsed.varName, mapped);
      const negWh = "(not " + substSmtSymbol(parsed.body, parsed.varName, wh) + ")";
      witnesses.push("(bvsub (bvadd " + rangeBase + " " + wh + ") " + primaryPtr + ")");
      // Sound weakening of `(= (rdx == 0) (forall vr. B))`:
      //   (rdx == 0 => B[mapped]) AND (rdx != 0 => not B[wh])
      ssaQf.push({
        sym: sd.sym,
        decl: sd.decl,
        def: "(and (=> (= " + sd.sym + " #x0000000000000000) " + instSk + ") (=> (not (= " + sd.sym + " #x0000000000000000)) " + negWh + "))",
      });
    } else if (primaryPtr !== null && rangeBase !== null && sd.def.startsWith("(= " + sd.sym + " (forall ")) {
      // Unbranched range summary (e.g., 4th fallthrough lane `ymm7` implied nonzero by merged `ymm8 != 0` and `ymm4 == ymm5 == ymm6 == 0`):
      // Sound implication `(=> tb_N body[mapped])` lets a sibling `falseRangeHits` witness prove `(not tb_N)`!
      const rInfo = resolveRangeDisp(rangeBase);
      if (rInfo === null) return null;
      unbranchedRangeForalls.push({ sym: sd.sym, decl: sd.decl, varName: parsed.varName, body: parsed.body, bPtr: rInfo.bPtr, dispHex: rInfo.dispHex });
    } else {
      return null;
    }
  }
  if (falseRangeHits.length > 0 && trueRangeForalls.length > 0) {
    for (let h = 0; h < falseRangeHits.length; h++) {
      const hit = falseRangeHits[h] as { wh: string; bPtr: string; dispHex: string | null };
      if (hit.dispHex !== null) continue;
      for (let t = 0; t < trueRangeForalls.length; t++) {
        const tf = trueRangeForalls[t] as { sym: string; varName: string; body: string; bPtr: string; dispHex: string | null };
        if (tf.bPtr !== hit.bPtr) continue;
        const mHit = tf.dispHex !== null ? "(bvsub " + hit.wh + " " + tf.dispHex + ")" : hit.wh;
        extraAsserts.push("(=> " + tf.sym + " " + substSmtSymbol(tf.body, tf.varName, mHit) + ")");
      }
    }
  }
  if (unbranchedRangeForalls.length > 0) {
    if (falseRangeHits.length === 0) return null;
    for (let u = 0; u < unbranchedRangeForalls.length; u++) {
      const uf = unbranchedRangeForalls[u] as { sym: string; decl: string; varName: string; body: string; bPtr: string; dispHex: string | null };
      const hit = falseRangeHits.find((h) => h.bPtr === uf.bPtr && h.dispHex === null);
      if (hit === undefined) return null;
      const mappedHit = uf.dispHex !== null ? "(bvsub " + hit.wh + " " + uf.dispHex + ")" : hit.wh;
      ssaQf.push({ sym: uf.sym, decl: uf.decl, def: "(=> " + uf.sym + " " + substSmtSymbol(uf.body, uf.varName, mappedHit) + ")" });
    }
  }

  // Soundly eliminate `scasb` and `bsf` `forall` hypotheses in `path` via ∀-elimination at `sk`.
  const pathQf: string[] = [];
  for (let i = 0; i < path.length; i++) {
    const p = path[i] as string;
    if (p.indexOf("(exists ") >= 0) return null;
    const fIdx = p.indexOf("(forall ((");
    if (fIdx < 0) {
      pathQf.push(p);
      continue;
    }
    const parsed = parseForallBv64At(p, fIdx);
    if (parsed === null) return null;
    if (fIdx === 0 && parsed.endIdx === p.length - 1) {
      const rangeBase = extractBvAddBase(parsed.body, parsed.varName);
      if (primaryPtr !== null && rangeBase !== null && rangeBase !== primaryPtr) {
        const mapped = "(bvsub (bvadd " + primaryPtr + " " + sk + ") " + rangeBase + ")";
        pathQf.push(substSmtSymbol(parsed.body, parsed.varName, mapped));
      } else {
        hypForalls.push({ varName: parsed.varName, body: parsed.body });
      }
    } else if (
      primaryPtr !== null &&
      p.startsWith("(=> (not tb_") &&
      parsed.endIdx === p.length - 3 &&
      p.slice(0, fIdx).indexOf("(forall ") < 0 &&
      parsed.body.indexOf("(forall ") < 0 &&
      parsed.body.indexOf("(exists ") < 0
    ) {
      // Strictly positive `forall` as final conjunct of `(=> (not tb_N) (and ... (forall bf. ...)))` from `bsf`:
      const rangeBase = extractBvAddBase(parsed.body, parsed.varName);
      if (pureGprGoal) {
        // On pure-GPR goals, keep only the first pure-BV bound conjunct (e.g. `(bvult ((_ zero_extend 32) ub_M) W)`) from the `bsf` consequent!
        const mBsf = p.match(/^\(=> \(not (\w+)\) \(and /);
        if (mBsf !== null) {
          const argStart = mBsf[0].length;
          const argEnd = p.charCodeAt(argStart) === 0x28 ? findMatchingParenSmt(p, argStart) : -1;
          if (argEnd > argStart) {
            const firstConj = p.slice(argStart, argEnd + 1);
            if (firstConj.indexOf("_mem") < 0 && firstConj.indexOf("(select ") < 0) {
              pathQf.push("(=> (not " + (mBsf[1] as string) + ") " + firstConj + ")");
            }
          }
        }
        continue;
      }
      const inst = !hasGoalForall
        ? "true"
        : rangeBase !== null
          ? substRangeVarForLiveSsa(parsed.body, parsed.varName, rangeBase, primaryPtr, sk)
          : substSmtSymbol(parsed.body, parsed.varName, sk);
      pathQf.push(p.slice(0, fIdx) + inst + p.slice(parsed.endIdx + 1));
    } else {
      return null;
    }
  }

  // Also include any `scasb` found witness `ub_N` if present in `pathQf`
  for (let i = 0; i < pathQf.length; i++) {
    const p = pathQf[i] as string;
    let pos = 0;
    while (pos < p.length) {
      const idx = p.indexOf("(select ", pos);
      if (idx < 0) break;
      const end = findMatchingParenSmt(p, idx);
      if (end < 0) break;
      const sp1 = p.indexOf(" ", idx + 8);
      if (sp1 > 0 && sp1 < end) {
        const addr = p.slice(sp1 + 1, end).trim();
        for (let b = 0; b < ptrBases.length; b++) {
          witnesses.push("(bvsub " + addr + " " + (ptrBases[b] as string) + ")");
        }
      }
      pos = idx + 8;
    }
  }

  // Handle goal containing both one positive `forall` and one positive `exists` inside `(ite flag (and ... (exists ...)) ...)` (e.g. has_nul_256b)
  let goalWork = goal;
  if (hasGoalForall && hasGoalExists) {
    // Instantiate the `exists` positively at any witness `w in witnesses` (`exists x. B(x)` is implied by `OR_{w} B(w)` -> sound strengthening of positive goal!).
    const eIdx = goalWork.indexOf("(exists ((");
    const eParsed = parseQuantBv64At(goalWork, eIdx);
    if (eParsed === null || eParsed.kind !== "exists") return null;
    // Check `exists` occurs positively (not under `not` or `=`):
    const openOps: string[] = [];
    for (let i = 0; i < eIdx; i++) {
      const c = goalWork.charCodeAt(i);
      if (c === 0x28) {
        const sp = goalWork.indexOf(" ", i + 1);
        openOps.push(sp > i && sp <= eIdx ? goalWork.slice(i + 1, sp) : "");
      } else if (c === 0x29) openOps.pop();
    }
    for (let i = 0; i < openOps.length; i++) {
      if (openOps[i] !== "and" && openOps[i] !== "or" && openOps[i] !== "ite") return null;
    }
    const disj: string[] = [];
    for (let i = 0; i < witnesses.length && i < 16; i++) {
      disj.push(substSmtSymbol(eParsed.body, eParsed.varName, witnesses[i] as string));
    }
    const strongExists = disj.length === 0 ? "false" : disj.length === 1 ? (disj[0] as string) : "(or " + disj.join(" ") + ")";
    goalWork = goalWork.slice(0, eIdx) + strongExists + goalWork.slice(eParsed.endIdx + 1);
  }

  const gIdx = goalWork.indexOf("(forall ((") >= 0 ? goalWork.indexOf("(forall ((") : goalWork.indexOf("(exists ((");
  let negGoalAssertion: string | null = null;
  if (gIdx < 0) {
    // Pure quantifier-free conjunct (e.g. bounds, ranking, `ite(idx < len, p[idx] == c, idx == len)`).
    // Note: if `goalWork` still references `sl_X_mem` vs `s0_mem` and `hypForalls` contains a `mem_unchanged_all`
    // hypothesis, instantiate `hypForalls` at `select` addresses too (already covered by `sk` if any).
    negGoalAssertion = "(not " + goalWork + ")";
  } else {
    const gQuant = parseQuantBv64At(goalWork, gIdx);
    if (gQuant === null) return null;
    if (goalWork.indexOf("(forall ((", gQuant.endIdx + 1) >= 0 || goalWork.indexOf("(exists ((", gQuant.endIdx + 1) >= 0) return null;

    const gSkBody = substSmtSymbol(gQuant.body, gQuant.varName, sk);
    const eqPrefixEnd = gIdx - 1;
    if (eqPrefixEnd >= 3 && goalWork.charCodeAt(eqPrefixEnd) === 0x20) {
      let eqStart = -1;
      let depth = 0;
      for (let i = eqPrefixEnd - 1; i >= 0; i--) {
        const c = goalWork.charCodeAt(i);
        if (c === 0x29) depth += 1;
        else if (c === 0x28) {
          if (depth === 0) {
            if (goalWork.startsWith("(= ", i)) eqStart = i;
            break;
          }
          depth -= 1;
        }
      }
      if (eqStart >= 0 && gQuant.endIdx + 1 < goalWork.length && goalWork.charCodeAt(gQuant.endIdx + 1) === 0x29) {
        const flagTerm = goalWork.slice(eqStart + 3, eqPrefixEnd).trim();
        const restGoal = goalWork.slice(0, eqStart) + "true" + goalWork.slice(gQuant.endIdx + 2);
        // Fast finite-domain per-lane decomposition (`0 <= qv < N`, N <= 64) when `path` carries an
        // `N`-bit `test` mask `(and (not tb_0) ... (not tb_{N-1}))` or its negation (e.g. 64-lane Teddy).
        if (gQuant.kind === "exists") {
          const boundMatch = gQuant.body.match(/^\(and \(and \(bvule #x0000000000000000 (\w+)\) \(bvult \1 #x([0-9a-f]{16})\)\) ([\s\S]+)\)$/);
          if (boundMatch !== null && boundMatch[1] === gQuant.varName) {
            const N = parseInt(boundMatch[2] as string, 16);
            const innerPred = boundMatch[3] as string;
            if (N >= 1 && N <= 64) {
              // Find an `N`-bit `(and (not tb_...) ...)` bound to `tb_K` in `liveSsa` whose truth value is fixed by `path`.
              let laneTbs: string[] | null = null;
              let maskIsZero = false;
              for (let si = 0; si < liveSsa.length; si++) {
                const sd = liveSsa[si] as SsaDef;
                const pfx = "(= " + sd.sym + " (and (not tb_";
                if (!sd.def.startsWith(pfx) || !sd.def.endsWith("))")) continue;
                const body = sd.def.slice(("(= " + sd.sym + " ").length, sd.def.length - 1);
                const ms = body.match(/\btb_\d+\b/g);
                if (ms === null || ms.length !== N) continue;
                const isT = path.indexOf(sd.sym) >= 0 || path.indexOf("(not (not " + sd.sym + "))") >= 0;
                const isF = path.indexOf("(not " + sd.sym + ")") >= 0;
                if (isT || isF) {
                  laneTbs = ms;
                  maskIsZero = isT;
                  break;
                }
              }
              if (laneTbs !== null && restGoal === "true") {
                const laneParts: string[][] = [];
                const flagExpect = maskIsZero ? "(not " + flagTerm + ")" : flagTerm;
                const flagSsa = pruneReachableSsa(liveSsa, [...path, flagTerm]);
                const pFlag: string[] = ["(set-logic QF_ABV)", ...headerDecls, ...flagSsa.map((d) => d.decl)];
                for (let i = 0; i < preAsserts.length; i++) pFlag.push("(assert " + (preAsserts[i] as string) + ")");
                for (let i = 0; i < flagSsa.length; i++) pFlag.push("(assert " + (flagSsa[i] as SsaDef).def + ")");
                for (let i = 0; i < path.length; i++) pFlag.push("(assert " + (path[i] as string) + ")");
                pFlag.push("(assert (not " + flagExpect + "))");
                pFlag.push("(check-sat)");
                laneParts.push(pFlag);

                for (let l = 0; l < N; l++) {
                  const tb = laneTbs[l] as string;
                  const predL = substSmtSymbol(innerPred, gQuant.varName, bv64Int(l));
                  const laneSsa = pruneReachableSsa(liveSsa, [tb, predL]);
                  const pl: string[] = ["(set-logic QF_ABV)", ...headerDecls, ...laneSsa.map((d) => d.decl)];
                  for (let i = 0; i < preAsserts.length; i++) pl.push("(assert " + (preAsserts[i] as string) + ")");
                  for (let i = 0; i < laneSsa.length; i++) pl.push("(assert " + (laneSsa[i] as SsaDef).def + ")");
                  if (maskIsZero) {
                    pl.push("(assert (not " + tb + "))");
                    pl.push("(assert " + predL + ")");
                  } else {
                    pl.push("(assert " + tb + ")");
                    pl.push("(assert (not " + predL + "))");
                  }
                  pl.push("(check-sat)");
                  laneParts.push(pl);
                }
                return laneParts;
              }
            }
          }
        }
        if (gQuant.kind === "forall") {
          const insts: string[] = [];
          for (let i = 0; i < witnesses.length && i < 64; i++) {
            insts.push(substSmtSymbol(gQuant.body, gQuant.varName, witnesses[i] as string));
          }
          const posDir = "(=> " + flagTerm + " " + gSkBody + ")";
          const negDir = insts.length === 0 ? flagTerm : "(=> (not " + flagTerm + ") (not (and " + insts.join(" ") + ")))";
          negGoalAssertion = restGoal === "true"
            ? "(not (and " + posDir + " " + negDir + "))"
            : "(not (and " + restGoal + " " + posDir + " " + negDir + "))";
        } else {
          const insts: string[] = [];
          for (let i = 0; i < witnesses.length && i < 256; i++) {
            insts.push("(not " + substSmtSymbol(gQuant.body, gQuant.varName, witnesses[i] as string) + ")");
          }
          const posDir = insts.length === 0 ? "(not " + flagTerm + ")" : "(=> " + flagTerm + " (not (and " + insts.join(" ") + ")))";
          const negDir = "(=> (not " + flagTerm + ") (not " + gSkBody + "))";
          negGoalAssertion = restGoal === "true"
            ? "(not (and " + posDir + " " + negDir + "))"
            : "(not (and " + restGoal + " " + posDir + " " + negDir + "))";
        }
      }
    }

    if (negGoalAssertion === null) {
      if (gQuant.kind === "exists") {
        // Sound witness instantiation for `(exists ((k (_ BitVec 64))) BODY)` (bare or inside positive `(or ...)` / `(and ...)`):
        // Replacing `(exists k. BODY(k))` with `(or BODY(w_0) ... BODY(w_m))` (or `false` if no witnesses) is a sound weakening.
        const openOps: Array<{ op: string; start: number }> = [];
        for (let i = 0; i < gIdx; i++) {
          const c = goalWork.charCodeAt(i);
          if (c === 0x28) {
            const sp = goalWork.indexOf(" ", i + 1);
            const op = sp > i && sp <= gIdx ? goalWork.slice(i + 1, sp) : "";
            openOps.push({ op, start: i });
          } else if (c === 0x29) {
            openOps.pop();
          }
        }
        let allPos = true;
        for (let i = 0; i < openOps.length; i++) {
          const frame = openOps[i] as { op: string; start: number };
          if (frame.op === "and" || frame.op === "or") continue;
          if (frame.op === "ite") {
            // In `(ite cond then else)`, `then` and `else` are monotonic positive positions (only `cond` is non-monotonic).
            const condStart = frame.start + 5;
            const condEnd = goalWork.charCodeAt(condStart) === 0x28
              ? findMatchingParenSmt(goalWork, condStart)
              : goalWork.indexOf(" ", condStart) - 1;
            if (condEnd > 0 && gIdx > condEnd) continue;
          }
          allPos = false;
          break;
        }
        if (!allPos) return null;
        let repl = "false";
        if (witnesses.length === 1) {
          repl = substSmtSymbol(gQuant.body, gQuant.varName, witnesses[0] as string);
        } else if (witnesses.length > 1) {
          const insts: string[] = [];
          for (let i = 0; i < witnesses.length && i < 16; i++) {
            insts.push(substSmtSymbol(gQuant.body, gQuant.varName, witnesses[i] as string));
          }
          repl = "(or " + insts.join(" ") + ")";
        }
        const weakGoal = goalWork.slice(0, gIdx) + repl + goalWork.slice(gQuant.endIdx + 1);
        negGoalAssertion = "(not " + weakGoal + ")";
      } else {
        const openOps: string[] = [];
        for (let i = 0; i < gIdx; i++) {
          const c = goalWork.charCodeAt(i);
          if (c === 0x28) {
            const sp = goalWork.indexOf(" ", i + 1);
            const op = sp > i && sp <= gIdx ? goalWork.slice(i + 1, sp) : "";
            openOps.push(op);
          } else if (c === 0x29) {
            openOps.pop();
          }
        }
        for (let i = 0; i < openOps.length; i++) {
          if (openOps[i] !== "and") return null;
        }
        const skGoal = goalWork.slice(0, gIdx) + gSkBody + goalWork.slice(gQuant.endIdx + 1);
        negGoalAssertion = "(not " + skGoal + ")";
      }
    }
  }

  const negGoalIsPureBv =
    !hasUnbranchedBsf &&
    !hasIteExistsHyp &&
    negGoalAssertion !== null &&
    negGoalAssertion.indexOf("(select ") < 0 &&
    negGoalAssertion.indexOf("(store ") < 0 &&
    negGoalAssertion.indexOf("_mem") < 0;
  const goalUsesSelect = !pureGprGoal && !negGoalIsPureBv && (goalWork.indexOf("(select ") >= 0 || goalWork.indexOf("(store ") >= 0 || goalWork.indexOf("_mem") >= 0 || (preInvQf !== null && preInvQf.indexOf("(select ") >= 0) || pathQf.some((p) => p.indexOf("(select ") >= 0 || p.indexOf("(store ") >= 0) || ssaQf.some((d) => d.def.indexOf("(select ") >= 0 || d.def.indexOf("(store ") >= 0));
  const keepExtraAsserts = goalUsesSelect;
  const baseLines: string[] = [goalUsesSelect ? "(set-logic QF_ABV)" : "(set-logic QF_BV)"];
  for (let i = 0; i < headerDecls.length; i++) {
    const hd = headerDecls[i] as string;
    if (!goalUsesSelect && hd.indexOf("(Array ") >= 0) continue;
    baseLines.push(hd);
  }
  for (let i = 0; i < liveSsa.length; i++) {
    const decl = (liveSsa[i] as SsaDef).decl;
    if (!goalUsesSelect && decl.indexOf("(Array ") >= 0) continue;
    baseLines.push(decl);
  }
  if (keepExtraAsserts) {
    for (let i = 0; i < extraDecls.length; i++) baseLines.push(extraDecls[i] as string);
  }
  baseLines.push("(declare-const " + sk + " (_ BitVec 64))");
  const usedSymsText =
    goalWork +
    " " +
    (preInvQf ?? "") +
    " " +
    hypForalls.map((h) => h.body).join(" ") +
    " " +
    ssaQf.map((s) => s.def).join(" ") +
    " " +
    pathQf.join(" ");
  for (let i = 0; i < preAsserts.length; i++) {
    const pa = preAsserts[i] as string;
    if (!goalUsesSelect && (pa.indexOf("(select ") >= 0 || pa.indexOf("(store ") >= 0 || pa.indexOf("_mem") >= 0)) continue;
    // Drop `preAsserts` referencing an entry register (`s0_*`) unused by this VC's goal/invariant/path
    // (e.g. auxiliary buffer-span parameters used only by separate memory-bounds VCs).
    const s0Matches = pa.match(/\bs0_[a-z0-9]+\b/g);
    if (s0Matches !== null) {
      let hasUnused = false;
      for (let m = 0; m < s0Matches.length; m++) {
        const sym = s0Matches[m] as string;
        if (sym !== "s0_mem" && usedSymsText.indexOf(sym) < 0) {
          hasUnused = true;
          break;
        }
      }
      if (hasUnused) continue;
    }
    baseLines.push("(assert " + pa + ")");
  }
  if (preInvQf !== null) {
    if (!goalUsesSelect && preInvQf.indexOf("_mem") >= 0) {
      const invParts = splitTopAnds(preInvQf).filter((p: string) => p.indexOf("_mem") < 0);
      if (invParts.length > 0) baseLines.push("(assert (and " + invParts.join(" ") + "))");
    } else {
      baseLines.push("(assert " + preInvQf + ")");
    }
  }
  const hiRecAsserts: string[] = [];
  // Instantiate `hypForalls` only when this conjunct actually touches memory (`select`),
  // so pure-GPR bound/ranking conjuncts stay tiny pure `QF_BV` formulas (~15 ms in Z3).
  if (goalUsesSelect) for (let i = 0; i < hypForalls.length; i++) {
    const hf = hypForalls[i] as { varName: string; body: string };
    // Instantiate prefix/negated-exists `hypForalls` at any `ew_K` witness declared in `headerDecls` (e.g. `core/memchr` `ite(exists ...)`).
    if (!hf.varName.startsWith("fa_")) {
      for (let h = 0; h < headerDecls.length; h++) {
        const hd = headerDecls[h] as string;
        const mEw = hd.match(/^\(declare-const (ew_\d+) \(_ BitVec 64\)\)$/);
        if (mEw !== null) {
          baseLines.push("(assert " + substSmtSymbol(hf.body, hf.varName, mEw[1] as string) + ")");
        }
      }
      // Also instantiate at any `(select s0_mem (bvadd p idx))` offset appearing in `pathQf` / `ssaQf` (e.g. `sl_9_rcx` on `memchr` found exit).
      if (primaryPtr !== null && pathQf.some((pq) => pq.indexOf("(select ") >= 0) || ssaQf.some((sd) => sd.def.indexOf("(select ") >= 0)) {
        const pScan = pathQf.join(" ") + " " + ssaQf.map((sd) => sd.def).join(" ");
        const addPfx = "(bvadd " + primaryPtr + " ";
        let pos = 0;
        const seenIdx = new Set<string>();
        while (seenIdx.size < 4) {
          const aIdx = pScan.indexOf(addPfx, pos);
          if (aIdx < 0) break;
          const aEnd = findMatchingParenSmt(pScan, aIdx);
          if (aEnd > aIdx + addPfx.length) {
            const idxExpr = pScan.slice(aIdx + addPfx.length, aEnd).trim();
            if (idxExpr.length > 0 && idxExpr.indexOf("sk_0") < 0 && idxExpr.indexOf("fa_") < 0 && !seenIdx.has(idxExpr)) {
              seenIdx.add(idxExpr);
              baseLines.push("(assert " + substSmtSymbol(hf.body, hf.varName, idxExpr) + ")");
            }
          }
          pos = aIdx + addPfx.length;
        }
      }
    }
    if (!hf.varName.startsWith("fa_") && !hasGoalForall && !hasGoalExists) continue;
    baseLines.push("(assert " + substSmtSymbol(hf.body, hf.varName, sk) + ")");
    if (hf.varName.startsWith("fa_") && primaryPtr !== null) {
      baseLines.push("(assert " + substSmtSymbol(hf.body, hf.varName, "(bvadd " + primaryPtr + " " + sk + ")") + ")");
      // Also instantiate at every `(select cur_mem addr)` address in `negGoalAssertion` / `pathQf`!
      const memScan = negGoalAssertion + " " + pathQf.join(" ") + " " + ssaQf.map((sd) => sd.def).join(" ");
      let mpos = 0;
      let mcnt = 0;
      const seenAddrs = new Set<string>();
      while (mpos < memScan.length && mcnt < 16) {
        const idx = memScan.indexOf("(select ", mpos);
        if (idx < 0) break;
        const end = findMatchingParenSmt(memScan, idx);
        if (end < 0) break;
        const sp1 = memScan.indexOf(" ", idx + 8);
        if (sp1 > 0 && sp1 < end) {
          const memNm = memScan.slice(idx + 8, sp1).trim();
          const addr = memScan.slice(sp1 + 1, end).trim();
          if (memNm !== "s0_mem" && addr.length > 0 && addr.indexOf("(forall") < 0 && !seenAddrs.has(addr)) {
            seenAddrs.add(addr);
            baseLines.push("(assert " + substSmtSymbol(hf.body, hf.varName, addr) + ")");
            mcnt += 1;
          }
        }
        mpos = idx + 8;
      }
    } else if (primaryPtr !== null) {
      // Detect recurrence stride `S` in `(bvsub VAR S)` inside `hf.body` (e.g. `s0_rbx` in Zstd LZ77 copy).
      // Instantiate at `sk - S` and `sk - 2*S` on `hi` parts (and `fa_` at `p + sk - 2*S` / `p + sk - 3*S`).
      let recStride: string | null = null;
      const subPat = "(bvsub " + hf.varName + " ";
      const subPos = hf.body.indexOf(subPat);
      if (subPos >= 0) {
        const sStart = subPos + subPat.length;
        const sEnd = hf.body.indexOf(")", sStart);
        if (sEnd > sStart) {
          const cand = hf.body.slice(sStart, sEnd).trim();
          if (cand.indexOf(" ") < 0 && cand.indexOf("(") < 0) recStride = cand;
        }
      }
      if (recStride !== null) {
        const twoS = "(bvadd " + recStride + " " + recStride + ")";
        const threeS = "(bvadd " + twoS + " " + recStride + ")";
        const fourS = "(bvadd " + twoS + " " + twoS + ")";
        hiRecAsserts.push("(assert " + substSmtSymbol(hf.body, hf.varName, "(bvsub " + sk + " " + recStride + ")") + ")");
        hiRecAsserts.push("(assert " + substSmtSymbol(hf.body, hf.varName, "(bvsub " + sk + " " + twoS + ")") + ")");
        hiRecAsserts.push("(assert " + substSmtSymbol(hf.body, hf.varName, "(bvsub " + sk + " " + threeS + ")") + ")");
        // Also instantiate any `frame_outside` `fa_` hypothesis at `p + (sk - 2*S / 3*S / 4*S)` for `hi`:
        for (let fi = 0; fi < hypForalls.length; fi++) {
          const fhf = hypForalls[fi] as { varName: string; body: string };
          if (!fhf.varName.startsWith("fa_")) continue;
          hiRecAsserts.push("(assert " + substSmtSymbol(fhf.body, fhf.varName, "(bvadd " + primaryPtr + " (bvsub " + sk + " " + twoS + "))") + ")");
          hiRecAsserts.push("(assert " + substSmtSymbol(fhf.body, fhf.varName, "(bvadd " + primaryPtr + " (bvsub " + sk + " " + threeS + "))") + ")");
          hiRecAsserts.push("(assert " + substSmtSymbol(fhf.body, fhf.varName, "(bvadd " + primaryPtr + " (bvsub " + sk + " " + fourS + "))") + ")");
        }
      }
    }
  }
  for (let i = 0; i < ssaQf.length; i++) {
    const def = (ssaQf[i] as SsaDef).def;
    if (!goalUsesSelect && (def.indexOf("(select ") >= 0 || def.indexOf("(store ") >= 0 || def.indexOf("_mem") >= 0)) continue;
    baseLines.push("(assert " + def + ")");
  }
  if (keepExtraAsserts) {
    for (let i = 0; i < extraAsserts.length; i++) baseLines.push("(assert " + (extraAsserts[i] as string) + ")");
  }
  for (let i = 0; i < pathQf.length; i++) {
    const pq = pathQf[i] as string;
    if (!goalUsesSelect && (pq.indexOf("(select ") >= 0 || pq.indexOf("(store ") >= 0 || pq.indexOf("_mem") >= 0)) continue;
    baseLines.push("(assert " + pq + ")");
  }

  // If `negGoalAssertion` is `(not (and c1 c2 ... cn))`, split into independent sound conjunct
  // sub-VCs (all must return `unsat`), avoiding 64-bit carry-chain cross-products in Z3!
  if (negGoalAssertion.startsWith("(not (and ") && negGoalAssertion.endsWith("))")) {
    const inner = negGoalAssertion.slice(5, negGoalAssertion.length - 1);
    const conjuncts = splitTopAnds(inner);
    if (conjuncts.length > 1) {
      const parts: string[][] = [];
      for (let i = 0; i < conjuncts.length; i++) {
        parts.push([...baseLines, "(assert (not " + (conjuncts[i] as string) + "))", "(check-sat)"]);
      }
      return parts;
    }
  }
  // Unconditional 64-bit ring factoring: when a loop pointer `basePtr` appears as
  // `(bvsub basePtr primaryPtr)` alongside `t_K = (bvadd basePtr delta)` in `(bvsub t_K primaryPtr)`,
  // introducing `done_0` with `(= basePtr (bvadd primaryPtr done_0))` and rewriting:
  //   `(bvsub basePtr primaryPtr)` -> `done_0`
  //   `(bvsub t_K primaryPtr)`     -> `(bvadd done_0 delta)`
  // is an exact identity in Z/2^64Z that eliminates chained 64-bit carry propagation in Z3 (100x faster).
  if (hasGoalForall && goalWork.indexOf("(forall ((fa_") < 0 && primaryPtr !== null && hypForalls.length > 0) {
    let splitBound: string | null = null;
    for (let i = 0; i < hypForalls.length; i++) {
      const hf = hypForalls[i] as { varName: string; body: string };
      if (hf.varName.startsWith("fa_")) continue;
      const pfx = "(bvult " + hf.varName + " (bvsub ";
      const idx = hf.body.indexOf(pfx);
      if (idx >= 0) {
        const subStart = idx + ("(bvult " + hf.varName + " ").length;
        const subEnd = findMatchingParenSmt(hf.body, subStart);
        if (subEnd > subStart) {
          splitBound = hf.body.slice(subStart, subEnd + 1);
          break;
        }
      }
    }
    if (splitBound !== null && splitBound.startsWith("(bvsub ") && splitBound.endsWith(" " + primaryPtr + ")")) {
      const basePtr = splitBound.slice(7, splitBound.length - primaryPtr.length - 2).trim();
      if (basePtr.length > 0 && basePtr.indexOf(" ") < 0) {
        const doneSym = "done_0";
        const rewriteLine = (line: string): string => {
          let out = line.split(splitBound).join(doneSym);
          for (let i = 0; i < ssaQf.length; i++) {
            const sd = ssaQf[i] as SsaDef;
            const addPfx = "(= " + sd.sym + " (bvadd " + basePtr + " ";
            if (sd.def.startsWith(addPfx) && sd.def.endsWith("))")) {
              const delta = sd.def.slice(addPfx.length, sd.def.length - 2);
              out = out.split("(bvsub " + sd.sym + " " + primaryPtr + ")").join("(bvadd " + doneSym + " " + delta + ")");
            }
          }
          return out;
        };
        const rwBase: string[] = [];
        let insertedDone = false;
        for (let i = 0; i < baseLines.length; i++) {
          const bl = baseLines[i] as string;
          if (!insertedDone && bl.startsWith("(assert ")) {
            rwBase.push("(declare-const " + doneSym + " (_ BitVec 64))");
            rwBase.push("(assert (= " + basePtr + " (bvadd " + primaryPtr + " " + doneSym + ")))");
            insertedDone = true;
          }
          rwBase.push(rewriteLine(bl));
        }
        const rwNeg = rewriteLine(negGoalAssertion);
        const loLines = [...rwBase, "(assert (bvult " + sk + " " + doneSym + "))", "(assert " + rwNeg + ")", "(check-sat)"];
        const hiPrefix = [...rwBase, "(assert (bvuge " + sk + " " + doneSym + "))"];
        // If `cur_mem != s0_mem` via a private stack frame (`s0_rsp` + `fa_`), decouple
        // stack-disjointness (`sk < span => cur_mem[p+sk] == s0_mem[p+sk]`) from scan arithmetic
        // via 3 sound lemmas (A: stack disjointness -> mem eq; B: hiExpr <= span; C: goal using mem eq).
        let hasStackFrame = false;
        let spanSym: string | null = null;
        let curMemSym: string | null = null;
        for (let i = 0; i < rwBase.length; i++) {
          const ln = rwBase[i] as string;
          if (ln.startsWith("(assert ") && ln.indexOf("s0_rsp") >= 0) hasStackFrame = true;
          if (spanSym === null && ln.startsWith("(assert (bvuge (bvadd " + primaryPtr + " ")) {
            const pfx = "(assert (bvuge (bvadd " + primaryPtr + " ";
            const spEnd = ln.indexOf(")", pfx.length);
            if (spEnd > pfx.length) {
              const cand = ln.slice(pfx.length, spEnd).trim();
              if (cand.indexOf(" ") < 0) spanSym = cand;
            }
          }
          if (curMemSym === null && ln.indexOf("(select sl_") >= 0) {
            const sIdx = ln.indexOf("(select sl_");
            const sEnd = ln.indexOf(" ", sIdx + 8);
            if (sEnd > sIdx + 8) curMemSym = ln.slice(sIdx + 8, sEnd);
          }
        }
        // Extract `hiExpr` from `rwNeg`: `(not (=> (and (bvule #x0000000000000000 sk_0) (bvult sk_0 HI)) ...))`
        let goalHiExpr: string | null = null;
        const hiNeedle = "(bvult " + sk + " ";
        const hiPos = rwNeg.indexOf(hiNeedle);
        if (hiPos >= 0) {
          const valStart = hiPos + hiNeedle.length;
          const valEnd = rwNeg.charCodeAt(valStart) === 0x28
            ? findMatchingParenSmt(rwNeg, valStart) + 1
            : rwNeg.indexOf(")", valStart);
          if (valEnd > valStart) goalHiExpr = rwNeg.slice(valStart, valEnd).trim();
        }
        if (hasStackFrame && spanSym !== null && curMemSym !== null && goalHiExpr !== null) {
          const memEq = "(= (select " + curMemSym + " (bvadd " + primaryPtr + " " + sk + ")) (select s0_mem (bvadd " + primaryPtr + " " + sk + ")))";
          const rwNoRsp: string[] = [];
          for (let i = 0; i < rwBase.length; i++) {
            const ln = rwBase[i] as string;
            if (ln.indexOf("s0_rsp") < 0) {
              rwNoRsp.push(ln);
            } else if (ln.startsWith("(assert (and ") && ln.endsWith("))")) {
              const inner = ln.slice("(assert ".length, ln.length - 1);
              const kept = splitTopAnds(inner).filter((p: string) => p.indexOf("s0_rsp") < 0);
              if (kept.length > 0) rwNoRsp.push("(assert (and " + kept.join(" ") + "))");
            }
          }
          const lemA = [...rwBase, "(assert (not (=> (bvult " + sk + " " + spanSym + ") " + memEq + ")))", "(check-sat)"];
          const lemB = [...rwNoRsp, "(assert (bvuge " + sk + " " + doneSym + "))", "(assert (not (=> (bvult " + sk + " " + goalHiExpr + ") (bvult " + sk + " " + spanSym + "))))", "(check-sat)"];
          const lemC = [...rwNoRsp, "(assert (bvuge " + sk + " " + doneSym + "))", "(assert (=> (bvult " + sk + " " + goalHiExpr + ") " + memEq + "))", "(assert " + rwNeg + ")", "(check-sat)"];
          return [loLines, lemA, lemB, lemC];
        }
        // If this loop body stores to memory (`tm_` in `ssaQf`) and advances `basePtr` by a small
        // constant stride `K` in [1, 16], split `hi` (`sk >= done_0`) into exact byte offsets
        // `sk == done_0 + 0..K-1` (plus `sk >= done_0 + K` when `goalHiExpr != (bvadd done_0 K)`).
        // That collapses nested `(store ...)` chains via constant-offset evaluation in Z3 (100x faster).
        let storeStride = 0;
        let hasStore = false;
        for (let i = 0; i < ssaQf.length; i++) {
          const sd = ssaQf[i] as SsaDef;
          if (sd.def.indexOf("(store ") >= 0) hasStore = true;
          const addPfx = "(= " + sd.sym + " (bvadd " + basePtr + " #x";
          if (sd.def.startsWith(addPfx) && sd.def.endsWith("))")) {
            const hexStr = sd.def.slice(addPfx.length, sd.def.length - 2);
            if (hexStr.length === 16) {
              const n = parseInt(hexStr, 16);
              if (n >= 1 && n <= 16) storeStride = n;
            }
          }
        }
        if (hasStore && storeStride > 0) {
          // On `loLines` (`sk < done_0`), the read indices never alias `[basePtr, basePtr + stride)`, so
          // neither the stored-byte definitions (`(concat`/`(select`) nor `fa_` frame axioms are needed;
          // dropping them is a sound weakening that lets Z3 solve `loLines` in milliseconds!
          const loBase = rwBase.filter((ln) =>
            !(ln.startsWith("(assert (= t_") && (ln.indexOf("(concat ") >= 0 || ln.indexOf("(select ") >= 0)) &&
            !(ln.startsWith("(assert (=> (or (bvult ") && ln.indexOf("(= (select ") >= 0),
          );
          // Sound 2-step lemma for `loLines`: first prove pure-BV `sk < done_0 => p + sk < basePtr`
          // (and `sk >= stride => p + (sk - stride) < basePtr` when `rwNeg` reads `p + (sk - stride)`),
          // then assume those address inequalities in `loLinesWeak` so Z3 collapses `(store ...)` in ms.
          const addrLtBase = "(bvult (bvadd " + primaryPtr + " " + sk + ") " + basePtr + ")";
          const noWrapDone = "(bvuge (bvadd " + primaryPtr + " " + doneSym + ") " + primaryPtr + ")";
          let loLemmaGoal = "(and " + noWrapDone + " " + addrLtBase + ")";
          const subNeedle = "(bvadd " + primaryPtr + " (bvsub " + sk + " ";
          const subIdx = rwNeg.indexOf(subNeedle);
          if (subIdx >= 0) {
            const stStart = subIdx + subNeedle.length;
            const stEnd = rwNeg.indexOf("))", stStart);
            if (stEnd > stStart) {
              const stSym = rwNeg.slice(stStart, stEnd).trim();
              if (stSym.indexOf(" ") < 0 && stSym.indexOf("(") < 0) {
                const subAddrLt = "(=> (bvuge " + sk + " " + stSym + ") (bvult (bvadd " + primaryPtr + " (bvsub " + sk + " " + stSym + ")) " + basePtr + "))";
                loLemmaGoal = "(and " + noWrapDone + " " + addrLtBase + " " + subAddrLt + ")";
              }
            }
          }
          // Build a pure `QF_BV` `loAddrLemma` by splitting any `(assert (and ...))` line and keeping only
          // non-Array conjuncts (e.g. `bvuge basePtr primaryPtr`, `bvult basePtr end`, `(= basePtr (bvadd p done_0))`).
          const bvOnlyBase: string[] = ["(set-logic QF_BV)"];
          for (let i = 0; i < loBase.length; i++) {
            const ln = loBase[i] as string;
            if (ln === "(set-logic QF_ABV)" || ln === "(set-logic QF_BV)" || ln.indexOf("(Array ") >= 0 || ln.indexOf("(store ") >= 0) continue;
            if (ln.indexOf("(select ") < 0) {
              bvOnlyBase.push(ln);
            } else if (ln.startsWith("(assert (and ") && ln.endsWith("))")) {
              const inner = ln.slice(8, ln.length - 1);
              const cjs = splitTopAnds(inner);
              for (let j = 0; j < cjs.length; j++) {
                const cj = cjs[j] as string;
                if (cj.indexOf("(select ") < 0 && cj.indexOf("(store ") < 0) bvOnlyBase.push("(assert " + cj + ")");
              }
            }
          }
          const loAddrLemma = [...bvOnlyBase, "(assert (bvult " + sk + " " + doneSym + "))", "(assert (not " + loLemmaGoal + "))", "(check-sat)"];
          const loLinesWeak = [...loBase, "(assert (bvult " + sk + " " + doneSym + "))", "(assert " + loLemmaGoal + ")", "(assert " + rwNeg + ")", "(check-sat)"];
          const outParts: string[][] = [loAddrLemma, loLinesWeak];
          const rwHiRec = hiRecAsserts.map(rewriteLine);
          // Also check if `preInv` has a small `or` over pointer distance `(or (= (bvsub basePtr reg) ...) ...)`
          // (e.g. `d == off || d == 2*off || d == 3*off` in overlap wildcopy); splitting those 2-3 cases
          // lets Z3 collapse array-index equality syntactically in milliseconds!
          const distCases: string[] = [];
          if (preInvQf !== null) {
            const pat = "(or (= (bvsub " + basePtr + " ";
            const pIdx = preInvQf.indexOf(pat);
            if (pIdx >= 0) {
              const pEnd = findMatchingParenSmt(preInvQf, pIdx);
              if (pEnd > pIdx) {
                let cPos = pIdx + 4;
                while (cPos < pEnd) {
                  while (cPos < pEnd && preInvQf.charCodeAt(cPos) === 0x20) cPos += 1;
                  if (cPos >= pEnd || preInvQf.charCodeAt(cPos) !== 0x28) break;
                  const cEnd = findMatchingParenSmt(preInvQf, cPos);
                  if (cEnd < 0 || cEnd > pEnd) break;
                  distCases.push(rewriteLine(preInvQf.slice(cPos, cEnd + 1)));
                  cPos = cEnd + 1;
                }
              }
            }
          }
          for (let k = 0; k < storeStride; k++) {
            const kTerm = k === 0 ? doneSym : "(bvadd " + doneSym + " " + bv64Int(k) + ")";
            if (distCases.length >= 2 && distCases.length <= 6) {
              for (let dc = 0; dc < distCases.length; dc++) {
                outParts.push([...rwBase, ...rwHiRec, "(assert " + (distCases[dc] as string) + ")", "(assert (= " + sk + " " + kTerm + "))", "(assert " + rwNeg + ")", "(check-sat)"]);
              }
            } else {
              outParts.push([...rwBase, ...rwHiRec, "(assert (= " + sk + " " + kTerm + "))", "(assert " + rwNeg + ")", "(check-sat)"]);
            }
          }
          const exactHi = "(bvadd " + doneSym + " " + bv64Int(storeStride) + ")";
          if (goalHiExpr !== exactHi) {
            outParts.push([...rwBase, "(assert (bvuge " + sk + " " + exactHi + "))", "(assert " + rwNeg + ")", "(check-sat)"]);
          }
          return outParts;
        }
        return [loLines, [...hiPrefix, ...hiRecAsserts.map(rewriteLine), "(assert " + rwNeg + ")", "(check-sat)"]];
      }
    }
  }
  // Sound 2-step lemma when an unbranched 4th-lane `bsf` target `tb_U` is implied false by `wh_0`
  // on a pure-BV bound goal (e.g. `ule(pos, len)`):
  //   Lemma 1: prove `(not tb_U)` from `wh_0` + `tb_0..2` (~50 ms in QF_ABV)
  //   Lemma 2: assume `(not tb_U)` + `(bvult ub_M W)` and prove the pure-BV goal (~12 ms in QF_BV)!
  if (hasUnbranchedBsf && !hasGoalForall && !hasGoalExists && goalWork.indexOf("(select ") < 0 && goalWork.indexOf("_mem") < 0 && unbranchedRangeForalls.length === 1) {
    const tbU = (unbranchedRangeForalls[0] as { sym: string }).sym;
    const lemma1 = [...baseLines, "(assert (not (not " + tbU + ")))", "(check-sat)"];
    const bvLines: string[] = ["(set-logic QF_BV)"];
    for (let i = 0; i < headerDecls.length; i++) {
      const hd = headerDecls[i] as string;
      if (hd.indexOf("(Array ") < 0) bvLines.push(hd);
    }
    for (let i = 0; i < liveSsa.length; i++) {
      const decl = (liveSsa[i] as SsaDef).decl;
      if (decl.indexOf("(Array ") < 0) bvLines.push(decl);
    }
    for (let i = 0; i < preAsserts.length; i++) {
      const pa = preAsserts[i] as string;
      if (pa.indexOf("_mem") < 0) bvLines.push("(assert " + pa + ")");
    }
    if (preInvQf !== null) {
      const invParts = splitTopAnds(preInvQf).filter((ip: string) => ip.indexOf("_mem") < 0);
      if (invParts.length > 0) bvLines.push("(assert (and " + invParts.join(" ") + "))");
    }
    for (let i = 0; i < ssaQf.length; i++) {
      const def = (ssaQf[i] as SsaDef).def;
      if (def.indexOf("(select ") < 0 && def.indexOf("(store ") < 0 && def.indexOf("_mem") < 0) bvLines.push("(assert " + def + ")");
    }
    bvLines.push("(assert (not " + tbU + "))");
    for (let i = 0; i < path.length; i++) {
      const pk = path[i] as string;
      const mBsf = pk.match(/^\(=> \(not (\w+)\) \(and /);
      if (mBsf !== null) {
        const argStart = mBsf[0].length;
        const argEnd = pk.charCodeAt(argStart) === 0x28 ? findMatchingParenSmt(pk, argStart) : -1;
        if (argEnd > argStart) {
          const firstConj = pk.slice(argStart, argEnd + 1);
          if (firstConj.indexOf("_mem") < 0 && firstConj.indexOf("(select ") < 0) {
            bvLines.push("(assert (=> (not " + (mBsf[1] as string) + ") " + firstConj + "))");
          }
        }
      } else if (pk.indexOf("(forall ") < 0 && pk.indexOf("_mem") < 0) {
        bvLines.push("(assert " + pk + ")");
      }
    }
    bvLines.push("(assert " + negGoalAssertion + ")");
    bvLines.push("(check-sat)");
    return [lemma1, bvLines];
  }
  // Exact 64-bit abelian group identity in Z/2^64Z:
  //   `(bvadd P (bvadd (bvsub X P) Y))` === `(bvadd X Y)` unconditionally for all P, X, Y in BV64.
  // Eliminating redundant `(P + ((X - P) + Y))` cancels 64-bit borrow/carry chains between `(select mem ...)` terms (~1000x faster in Z3).
  if (!hasGoalForall && primaryPtr !== null && negGoalAssertion.indexOf("(bvadd " + primaryPtr + " (bvadd (bvsub ") >= 0) {
    let simplifiedNeg = negGoalAssertion;
    const pfx = "(bvadd " + primaryPtr + " (bvadd (bvsub ";
    let searchFrom = 0;
    while (true) {
      const idx = simplifiedNeg.indexOf(pfx, searchFrom);
      if (idx < 0) break;
      const outerEnd = findMatchingParenSmt(simplifiedNeg, idx);
      const innerAddStart = idx + ("(bvadd " + primaryPtr + " ").length;
      const subStart = innerAddStart + "(bvadd ".length;
      const subEnd = findMatchingParenSmt(simplifiedNeg, subStart);
      if (outerEnd > subEnd && subEnd > subStart) {
        const subExpr = simplifiedNeg.slice(subStart, subEnd + 1);
        const subSfx = " " + primaryPtr + ")";
        if (subExpr.startsWith("(bvsub ") && subExpr.endsWith(subSfx)) {
          const xExpr = subExpr.slice("(bvsub ".length, subExpr.length - subSfx.length);
          const yExpr = simplifiedNeg.slice(subEnd + 2, outerEnd - 1);
          const repl = "(bvadd " + xExpr + " " + yExpr + ")";
          simplifiedNeg = simplifiedNeg.slice(0, idx) + repl + simplifiedNeg.slice(outerEnd + 1);
          searchFrom = idx + repl.length;
          continue;
        }
      }
      searchFrom = idx + 1;
    }
    return [[...baseLines, "(assert " + simplifiedNeg + ")", "(check-sat)"]];
  }
  return [[...baseLines, "(assert " + negGoalAssertion + ")", "(check-sat)"]];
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

/**
 * Decode reachable x86-64 instructions starting at offset 0.
 * Fast path: linear `decodeLeaf(bytes)`. If linear decoding fails on unreachable dead padding
 * bytes after an unconditional `jmp`/`ret` (e.g. zero-byte alignment gaps between cold blocks),
 * falls back to CFG-reachable block decoding through the same `decodeLeaf` decoder, still
 * failing closed on any undecodable reachable instruction.
 */
function decodeReachable(bytes: readonly number[]): { ok: true; insns: DecodedInsn[] } | { ok: false; message: string } {
  const linear = decodeLeaf(bytes);
  if (linear.ok) return { ok: true, insns: linear.insns };
  const byOff = new Map<number, DecodedInsn>();
  const work: number[] = [0];
  const visited = new Set<number>();
  while (work.length > 0) {
    let cur = work.pop() as number;
    while (cur >= 0 && cur < bytes.length && !visited.has(cur)) {
      visited.add(cur);
      // Try decoding a minimal 1-instruction prefix (1..15 bytes) starting at `cur` via `decodeLeaf`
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
        return { ok: false, message: linear.message };
      }
      byOff.set(cur, found);
      const op = found.opName;
      if (found.branchTarget !== null && found.branchTarget >= 0 && found.branchTarget < bytes.length && !visited.has(found.branchTarget)) {
        work.push(found.branchTarget);
      }
      if (op === "ret" || op === "jmp") break;
      cur += found.length;
    }
  }
  const insns = Array.from(byOff.values()).sort((a, b) => a.offset - b.offset);
  return insns.length > 0 ? { ok: true, insns } : { ok: false, message: linear.message };
}

/**
 * Collect every architectural register (GPR, SIMD xmm/ymm/zmm, opmask k0..k7) that reachable
 * instructions in `bytes` may write, failing closed if reachable decoding fails.
 */
export function collectCalleeClobberRegs(
  bytes: readonly number[],
): { ok: true; clobbers: string[] } | { ok: false; message: string } {
  const dec = decodeReachable(bytes);
  if (!dec.ok) return dec;
  const clobberSet = new Set<string>();
  for (let i = 0; i < dec.insns.length; i++) {
    const ins = dec.insns[i] as DecodedInsn;
    for (let j = 0; j < ins.writesRegs.length; j++) {
      const w = ins.writesRegs[j] as string;
      if (w !== "rsp") clobberSet.add(w);
    }
    if (ins.opName === "vzeroupper" || ins.opName === "vzeroall") {
      for (let v = 0; v < 16; v++) clobberSet.add("zmm" + String(v));
    }
    if (ins.opName === "scasb") {
      clobberSet.add("rdi");
      clobberSet.add("rcx");
    }
  }
  return { ok: true, clobbers: Array.from(clobberSet) };
}

function addInsnWrittenVecs(
  di: DecodedInsn,
  out: Set<number>,
  calleeByTarget: Map<number, CalleeSummaryHint> | null,
): void {
  if (di.dstReg !== null) {
    const vi = parseVecRegIndex(di.dstReg);
    if (vi >= 0) out.add(vi);
  }
  for (let j = 0; j < di.writesRegs.length; j++) {
    const vi = parseVecRegIndex(di.writesRegs[j] as string);
    if (vi >= 0) out.add(vi);
  }
  if (di.opName === "vzeroupper" || di.opName === "vzeroall") {
    for (let v = 0; v < 16; v++) out.add(v);
  }
  if (calleeByTarget !== null && di.branchTarget !== null) {
    const cs = calleeByTarget.get(di.branchTarget);
    if (cs !== undefined) {
      for (let j = 0; j < cs.clobbers.length; j++) {
        const vi = parseVecRegIndex(cs.clobbers[j] as string);
        if (vi >= 0) out.add(vi);
      }
    }
  }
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

export function emitX64ProofVcs(
  bytes: readonly number[],
  spec: RoutineSpec,
  hints: ProofHints | null,
  optionsOrEraseOnly?: X64ProveOptions | boolean,
): VcEmitResult {
  const options: X64ProveOptions | undefined =
    typeof optionsOrEraseOnly === "boolean" ? { eraseOnly: optionsOrEraseOnly } : optionsOrEraseOnly;
  const eraseOnly = options?.eraseOnly === true;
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

  const decoded = decodeReachable(bytes);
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

  const invByOffset = new Map<number, HintInvariant>();
  const stopOffsets = new Set<number>();
  const exitOffsets = new Set<number>();
  if (hints !== null) {
    if (hints.exitOffsets !== undefined && hints.exitOffsets.length > 0) {
      return {
        ok: false,
        code: "prove-invalid-exit-offset",
        message: "proof.json hints may not declare exit_offsets; routines must exit via ret (or explicit out-of-slice --fragment-exit on standalone fragments)",
      };
    }
    if (hints.stackBytes !== undefined && hints.stackBytes > 0) {
      return {
        ok: false,
        code: "prove-hint-conflict",
        message: "proof.json hints may not set or widen stack_bytes; use the contract or standalone spec stack_bytes only",
      };
    }
    if (hints.calleeSummaries !== undefined && hints.calleeSummaries.length > 0) {
      return {
        ok: false,
        code: "prove-unverified-callee",
        message: "proof.json hints may not supply unverified callee_summaries; pass proved callees via --callee",
      };
    }
    if (
      (hints.vecSplats !== undefined && hints.vecSplats.length > 0) ||
      (hints.vecLut16s !== undefined && hints.vecLut16s.length > 0) ||
      (hints.stackU8Assumes !== undefined && hints.stackU8Assumes.length > 0)
    ) {
      return {
        ok: false,
        code: "prove-unproved-entry-hint",
        message: "proof.json hints may not supply unproved vec_splats, vec_lut16, or stack_u8_assumes",
      };
    }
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
  if (options !== undefined && options.fragmentExits !== undefined && options.fragmentExits.length > 0) {
    if (spec.contractId !== null) {
      return {
        ok: false,
        code: "prove-invalid-exit-offset",
        message: "contract-backed routines may not use fragment_exits and must return via ret",
      };
    }
    const reachableExternalTargets = new Set<number>();
    for (let i = 0; i < decoded.insns.length; i++) {
      const di = decoded.insns[i] as DecodedInsn;
      if (di.branchTarget !== null && (di.branchTarget < 0 || di.branchTarget >= bytes.length)) {
        reachableExternalTargets.add(di.branchTarget);
      }
      if (di.offset + di.length === bytes.length && di.opName !== "ret" && di.opName !== "jmp") {
        reachableExternalTargets.add(bytes.length);
      }
    }
    for (let i = 0; i < options.fragmentExits.length; i++) {
      const off = options.fragmentExits[i] as number;
      if (off >= 0 && off < bytes.length) {
        return {
          ok: false,
          code: "prove-invalid-exit-offset",
          message: `fragment exit offset 0x${off.toString(16)} is inside routine slice [0, 0x${bytes.length.toString(16)}) and would cut off reachable execution`,
        };
      }
      if (!reachableExternalTargets.has(off)) {
        return {
          ok: false,
          code: "prove-invalid-exit-offset",
          message: `fragment exit offset ${String(off)} is not targeted by any control transfer in the routine slice`,
        };
      }
      exitOffsets.add(off);
    }
  }

  const bindings = buildBindings(spec, hints);
  if (!bindings.ok) return bindings;
  const { paramBindings, retBindings } = bindings;
  const retExprs = new Map<string, SpecExpr>();
  if (hints !== null && hints.retExprs !== undefined) {
    for (let i = 0; i < hints.retExprs.length; i++) {
      const re = hints.retExprs[i] as NonNullable<ProofHints["retExprs"]>[number];
      retExprs.set(re.result, re.expr);
    }
  }
  // Compute the exact set of instructions that can reach any cutpoint along the decoded CFG.
  // Any instruction outside `canReachCutpoint` (e.g. a post-loop `vzeroupper` or tail-call epilogue)
  // can never execute before reaching a cutpoint or on any cutpoint-to-cutpoint path.
  const canReachCutpoint = new Set<number>();
  const reachableFromCutpoint = new Set<number>();
  if (hints !== null && hints.invariants.length > 0) {
    const preds = new Map<number, number[]>();
    const succs = new Map<number, number[]>();
    for (let i = 0; i < decoded.insns.length; i++) {
      const di = decoded.insns[i] as DecodedInsn;
      const op = di.opName;
      const sl: number[] = [];
      if (op !== "ret" && op !== "jmp") {
        const nextOff = di.offset + di.length;
        if (insnMap.has(nextOff)) {
          sl.push(nextOff);
          let pl = preds.get(nextOff);
          if (pl === undefined) { pl = []; preds.set(nextOff, pl); }
          pl.push(di.offset);
        }
      }
      if (op !== "call" && di.branchTarget !== null && insnMap.has(di.branchTarget)) {
        sl.push(di.branchTarget);
        let pl = preds.get(di.branchTarget);
        if (pl === undefined) { pl = []; preds.set(di.branchTarget, pl); }
        pl.push(di.offset);
      }
      succs.set(di.offset, sl);
    }
    const q: number[] = [];
    const fq: number[] = [];
    for (let h = 0; h < hints.invariants.length; h++) {
      const cOff = (hints.invariants[h] as HintInvariant).offset;
      if (!canReachCutpoint.has(cOff)) {
        canReachCutpoint.add(cOff);
        q.push(cOff);
      }
      if (!reachableFromCutpoint.has(cOff)) {
        reachableFromCutpoint.add(cOff);
        fq.push(cOff);
      }
    }
    while (q.length > 0) {
      const cur = q.pop() as number;
      const pl = preds.get(cur);
      if (pl === undefined) continue;
      for (let i = 0; i < pl.length; i++) {
        const pOff = pl[i] as number;
        if (!canReachCutpoint.has(pOff)) {
          canReachCutpoint.add(pOff);
          q.push(pOff);
        }
      }
    }
    while (fq.length > 0) {
      const cur = fq.pop() as number;
      const sl = succs.get(cur);
      if (sl === undefined) continue;
      for (let i = 0; i < sl.length; i++) {
        const sOff = sl[i] as number;
        if (!reachableFromCutpoint.has(sOff)) {
          reachableFromCutpoint.add(sOff);
          fq.push(sOff);
        }
      }
    }
  }
  const writtenVecRegs = new Set<number>();
  const writtenGprs = new Set<string>();
  for (let i = 0; i < decoded.insns.length; i++) {
    const di = decoded.insns[i] as DecodedInsn;
    if (canReachCutpoint.size > 0 && !canReachCutpoint.has(di.offset)) continue;
    addInsnWrittenVecs(di, writtenVecRegs, null);
    if (di.dstReg !== null) {
      const gi = lookupSubReg(di.dstReg);
      if (gi !== null) writtenGprs.add(gi.base);
    }
    for (let j = 0; j < di.writesRegs.length; j++) {
      const wgi = lookupSubReg(di.writesRegs[j] as string);
      if (wgi !== null) writtenGprs.add(wgi.base);
    }
    if (di.opName === "push" || di.opName === "pop") writtenGprs.add("rsp");
    if (di.opName === "scasb") {
      writtenGprs.add("rdi");
      writtenGprs.add("rcx");
    }
  }
  const nextSym = { n: 0 };
  const termBudget = { remaining: MAX_TERM_CHARS };
  const entry = freshState("s0", 0, nextSym, termBudget);
  const foldFnNames = new Map<string, string>();
  const baseHeader: string[] = [
    "(set-option :produce-models false)",
    ...entry.decls,
  ];
  const preAsserts: string[] = [];

  const paramTerms = new Map<string, string>();
  const readOnlyVecSplats = new Map<number, string[]>();
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const regName = paramBindings.get(p.name);
    if (regName === undefined) return { ok: false, code: "prove-binding-error", message: `no register binding for '${p.name}'` };
    const extLoc: ExtendedParamLoc | null = parseExtendedParamLoc(regName);
    let pTerm: string | null = null;
    if (extLoc !== null) {
      if (extLoc.kind === "vec_lane0") {
        const sym = "p_" + String(i) + "_u8";
        baseHeader.push("(declare-const " + sym + " (_ BitVec 8))");
        const lanes: string[] = [sym];
        for (let l = 1; l < 64; l++) lanes.push("#x00");
        entry.st.vecLanes.set(extLoc.vecIdx, lanes);
        pTerm = sym;
      } else if (extLoc.kind === "vec_splat8") {
        const sym = "p_" + String(i) + "_u8";
        baseHeader.push("(declare-const " + sym + " (_ BitVec 8))");
        const lanes: string[] = [];
        for (let l = 0; l < 64; l++) lanes.push(sym);
        entry.st.vecLanes.set(extLoc.vecIdx, lanes);
        if (!writtenVecRegs.has(extLoc.vecIdx)) {
          readOnlyVecSplats.set(extLoc.vecIdx, lanes);
        }
        pTerm = sym;
      } else if (extLoc.kind === "vec_lut16") {
        const sym = "p_" + String(i) + "_ptr";
        baseHeader.push("(declare-const " + sym + " (_ BitVec 64))");
        entry.st.vecLutPtr.set(extLoc.vecIdx, { mem: "s0_mem", ptr: sym });
        pTerm = sym;
      } else if (extLoc.kind === "stack_u8") {
        const addr = extLoc.disp === 0 ? "s0_rsp" : "(bvadd s0_rsp " + bv64Int(extLoc.disp) + ")";
        pTerm = "(select s0_mem " + addr + ")";
      }
    } else {
      pTerm = readReg(entry.st, regName);
    }
    if (pTerm === null) return { ok: false, code: "prove-binding-error", message: `invalid location '${regName}' for '${p.name}'` };
    paramTerms.set(p.name, pTerm);
  }

  function readSpan64(spanParam: string): string | null {
    const raw = paramTerms.get(spanParam) ?? null;
    if (raw === null) return null;
    const sp = findParam(spec, spanParam);
    if (sp !== null && sp.kind === "int" && sp.sort === "u32") return "((_ zero_extend 32) " + raw + ")";
    if (sp !== null && sp.kind === "int" && sp.sort === "u8") return "((_ zero_extend 56) " + raw + ")";
    return raw;
  }

  // Contract bounds + pointer non-wrap + disjoint_pairs
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const pTerm = paramTerms.get(p.name) ?? null;
    if (pTerm === null) return { ok: false, code: "prove-binding-error", message: `no binding term for '${p.name}'` };
    if (p.kind === "int") {
      if (p.min !== null) preAsserts.push("(bvuge " + pTerm + " " + u65ToSmt(p.min, p.sort) + ")");
      if (p.max !== null) preAsserts.push("(bvule " + pTerm + " " + u65ToSmt(p.max, p.sort) + ")");
    } else {
      if (!p.nullable) preAsserts.push("(not (= " + pTerm + " " + bv64Int(0) + "))");
      if (p.spanParam !== null) {
        const spTerm = readSpan64(p.spanParam);
        if (spTerm !== null) {
          preAsserts.push("(bvuge (bvadd " + pTerm + " " + spTerm + ") " + pTerm + ")");
        }
      } else if (p.fixedSpan !== null) {
        preAsserts.push("(bvuge (bvadd " + pTerm + " " + bv64Int(p.fixedSpan) + ") " + pTerm + ")");
      }
    }
  }
  // Soundness (Finding 3): never let untrusted proof hints widen `stackBytes`; use the contract/spec value only.
  const effSpec: RoutineSpec = spec;
  const privBytes = effSpec.stackBytes + effSpec.redZoneBytes;
  const readRegions: { lo: string; hi: string; nonNull?: string }[] = [];
  const writeRegions: { lo: string; hi: string; nonNull?: string }[] = [];
  const routineWritesMem = decoded.insns.some(
    (di) => di.opName === "push" || di.opName === "call" || di.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite"),
  );
  const routineHasRetOrTail =
    decoded.insns.some((di) => di.opName === "ret") ||
    (options !== undefined && options.verifiedCallees !== undefined && options.verifiedCallees.some((c) => c.tailCall));
  const emitRspDisjoint = privBytes > 0 || (routineWritesMem && routineHasRetOrTail);
  if (emitRspDisjoint) {
    // Entry `s0_rsp` holds the caller's 8-byte return address at `[s0_rsp, s0_rsp + 8)`, and the
    // routine's private stack occupies `[s0_rsp - privBytes, s0_rsp)`. Keep both non-wrapping and
    // disjoint from all pointer parameters.
    preAsserts.push("(bvuge s0_rsp " + bv64Int(privBytes + 16) + ")");
    preAsserts.push("(bvule s0_rsp #xffffffffffff0000)");
  }
  const privLo = privBytes > 0 ? "(bvsub s0_rsp " + bv64Int(privBytes) + ")" : "s0_rsp";
  const retAddrHi = "(bvadd s0_rsp #x0000000000000008)";
  if (privBytes > 0) {
    readRegions.push({ lo: privLo, hi: "s0_rsp" });
    writeRegions.push({ lo: privLo, hi: "s0_rsp" });
  }
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const regName = paramBindings.get(p.name);
    if (regName !== undefined) {
      const extLoc = parseExtendedParamLoc(regName);
      if (extLoc !== null && extLoc.kind === "stack_u8") {
        const sLo = extLoc.disp === 0 ? "s0_rsp" : "(bvadd s0_rsp " + bv64Int(extLoc.disp) + ")";
        const sHi = "(bvadd s0_rsp " + bv64Int(extLoc.disp + 1) + ")";
        preAsserts.push("(bvuge " + sLo + " s0_rsp)");
        preAsserts.push("(bvuge " + sHi + " " + sLo + ")");
        readRegions.push({ lo: sLo, hi: sHi });
      }
    }
    if (p.kind !== "ptr") continue;
    const pTerm = paramTerms.get(p.name) ?? null;
    if (pTerm === null) continue;
    let spanTerm: string | null = null;
    if (p.spanParam !== null) {
      spanTerm = readSpan64(p.spanParam);
    } else if (p.fixedSpan !== null) {
      spanTerm = bv64Int(p.fixedSpan);
    }
    if (spanTerm !== null) {
      const pHi = "(bvadd " + pTerm + " " + spanTerm + ")";
      if (emitRspDisjoint) {
        // A pointer that touches nothing (`span == 0`) may sit anywhere, including inside the
        // private stack or the return-address slot: it is a valid empty input, so excluding it
        // would prove the routine only for the inputs it was not called with.
        preAsserts.push(
          "(or (bvule " + pHi + " " + privLo + ") (bvuge " + pTerm + " " + retAddrHi + ") (= " + spanTerm + " " + bv64Int(0) + "))",
        );
      }
      const region = p.nullable ? { lo: pTerm, hi: pHi, nonNull: pTerm } : { lo: pTerm, hi: pHi };
      if (p.access === "read" || p.access === "readwrite") {
        readRegions.push(region);
      }
      if (p.access === "write" || p.access === "readwrite") {
        writeRegions.push(region);
      }
    }
  }

  // Declare guarded fold functions + axioms (`n < count`, `count < 2^64 - 1`)
  const nextQuantId = { n: 0 };
  const ctxBase: LowerCtx = {
    spec: effSpec,
    entryState: entry.st,
    curState: entry.st,
    paramBindings,
    paramTerms,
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
  const foldNonVacuityAxioms: string[] = [];
  const foldInfos: FoldAxiomInfo[] = [];
  const pendingSafetyVcs: { name: string; asserts: string[] | null; includeFolds: boolean; goal: string }[] = [];
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i] as SpecFold;
    // Always use generated sequential SMT identifiers so untrusted spec names never reach SMT-LIB2.
    const fnName = "fold_" + String(i);
    foldFnNames.set(f.name, fnName);
    baseHeader.push("(declare-fun " + fnName + " ((_ BitVec 64)) " + smtSortOf(f.sort) + ")");
    const cntReg = paramBindings.get(f.count);
    const ptrReg = paramBindings.get(f.ptr);
    const cntTerm = cntReg !== undefined ? readReg(entry.st, cntReg) : null;
    const ptrTerm = ptrReg !== undefined ? readReg(entry.st, ptrReg) : null;
    if (cntTerm === null || ptrTerm === null) {
      return { ok: false, code: "prove-binding-error", message: `fold '${f.name}' missing pointer or count binding` };
    }
    preAsserts.push("(bvult " + cntTerm + " #xffffffffffffffff)");
    const initLowered = lowerExprChecked(f.init, ctxBase);
    if (initLowered === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering fold '${f.name}' init` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' init` };
    }
    if (initLowered.safe !== "true") {
      pendingSafetyVcs.push({
        name: "vc_fold_" + String(i) + "_init_div_zero",
        asserts: null,
        includeFolds: true,
        goal: initLowered.safe,
      });
    }
    const baseAssert = "(= (" + fnName + " " + bv64Int(0) + ") " + initLowered.term + ")";
    foldAxioms.push(baseAssert);
    foldNonVacuityAxioms.push(baseAssert);
    const elemWidth = f.elem === "u8" ? 1 : 8;
    const stepIdx = "fn_" + String(i);
    const stepOff = elemWidth === 1 ? stepIdx : "(bvmul " + stepIdx + " " + bv64Int(8) + ")";
    const ptr2Name = f.ptr2 ?? null;
    const ptr2Reg = ptr2Name !== null ? paramBindings.get(ptr2Name) : undefined;
    const ptr2Term = ptr2Reg !== undefined ? readReg(entry.st, ptr2Reg) : null;
    if (ptr2Name !== null && ptr2Term === null) {
      return { ok: false, code: "prove-lower-error", message: `fold '${f.name}' references unbound ptr2 '${ptr2Name}'` };
    }
    ctxBase.accTerm = "(" + fnName + " " + stepIdx + ")";
    ctxBase.elemTerm = loadMem(entry.st.mem, "(bvadd " + ptrTerm + " " + stepOff + ")", elemWidth);
    ctxBase.elem2Term = ptr2Term !== null ? loadMem(entry.st.mem, "(bvadd " + ptr2Term + " " + stepOff + ")", elemWidth) : null;
    ctxBase.accSort = f.sort;
    ctxBase.elemSort = f.elem === "u8" ? "u8" : "u64";
    const stepLowered = lowerExprChecked(f.step, ctxBase);
    ctxBase.accTerm = null;
    ctxBase.elemTerm = null;
    ctxBase.elem2Term = null;
    ctxBase.accSort = null;
    ctxBase.elemSort = null;
    if (stepLowered === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering fold '${f.name}' step` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' step` };
    }
    if (stepLowered.safe !== "true") {
      pendingSafetyVcs.push({
        name: "vc_fold_" + String(i) + "_step_div_zero",
        asserts: null,
        includeFolds: true,
        goal: "(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + cntTerm + ") " + stepLowered.safe + "))",
      });
    }
    const stepBody = "(=> (bvult " + stepIdx + " " + cntTerm + ") (= (" + fnName + " (bvadd " + stepIdx + " " + bv64Int(1) + ")) " + stepLowered.term + "))";
    foldAxioms.push("(forall ((" + stepIdx + " (_ BitVec 64))) " + stepBody + ")");
    foldNonVacuityAxioms.push("(forall ((" + stepIdx + " (_ BitVec 64))) (! " + stepBody + " :pattern ((" + fnName + " " + stepIdx + "))))");
    foldInfos.push({ fnName, stepIdx, cntTerm, baseAssert, stepBody });
  }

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
        asserts: preAsserts.slice(),
        includeFolds: true,
        goal: lowered.safe,
      });
    }
    const letSym = "let_" + String(i);
    baseHeader.push("(declare-const " + letSym + " " + smtSortOf(l.sort) + ")");
    preAsserts.push("(= " + letSym + " " + lowered.term + ")");
    ctxBase.letTerms.set(l.name, letSym);
  }

  // Lower requires
  for (let i = 0; i < spec.requires.length; i++) {
    const req = lowerExprChecked(spec.requires[i] as SpecExpr, ctxBase);
    if (req === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded while lowering requires[${String(i)}]` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower requires[${String(i)}]` };
    }
    if (req.safe !== "true") {
      pendingSafetyVcs.push({
        name: "vc_requires_" + String(i) + "_div_zero",
        asserts: preAsserts.slice(),
        includeFolds: true,
        goal: req.safe,
      });
    }
    preAsserts.push(req.term);
  }

  // Soundness (Finding 7): entry_assumes from proof.json are NEVER trusted as unproved preconditions.
  // Each entry_assume is lowered and MUST be proved implied by `spec.requires` via `vc_entry_assume_<i>`.
  const entryAssumeChecks: string[] = [];
  if (hints !== null && hints.entryAssumes !== undefined) {
    for (let i = 0; i < hints.entryAssumes.length; i++) {
      const ea = lowerExpr(hints.entryAssumes[i] as SpecExpr, ctxBase);
      if (ea === null) {
        return { ok: false, code: "prove-lower-error", message: `cannot lower entry_assumes[${String(i)}]` };
      }
      entryAssumeChecks.push(ea);
    }
  }

  const ptrBases: string[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind !== "ptr") continue;
    const pt = paramTerms.get(p.name) ?? null;
    if (pt !== null) ptrBases.push(pt);
  }

  const vcs: SmtVc[] = [];
  let totalSmtChars = 0;
  function pushVc(name: string, kind: SmtVcKind, lines: string[], qfPartsLines?: string[][]): { ok: true } | { ok: false; code: string; message: string } {
    const vc = makeVc(name, kind, lines, qfPartsLines);
    if (vc === null || totalSmtChars + vc.smt2.length > MAX_TOTAL_SMT_CHARS) {
      return { ok: false, code: "prove-term-budget", message: `SMT-LIB2 output exceeded size budget on VC '${name}'` };
    }
    totalSmtChars += vc.smt2.length;
    vcs.push(vc);
    return { ok: true };
  }

  // VC 0: Non-vacuity check on `spec`'s own preconditions (MUST be `sat`)
  const nvLines: string[] = [...baseHeader];
  for (let i = 0; i < preAsserts.length; i++) nvLines.push("(assert " + (preAsserts[i] as string) + ")");
  for (let i = 0; i < foldNonVacuityAxioms.length; i++) nvLines.push("(assert " + (foldNonVacuityAxioms[i] as string) + ")");
  nvLines.push("(check-sat)");
  const nvPush = pushVc("vc_non_vacuity", "non_vacuity", nvLines);
  if (!nvPush.ok) return nvPush;

  // Div/rem-by-zero safety VCs for `folds`, `lets`, and `requires`.
  for (let i = 0; i < pendingSafetyVcs.length; i++) {
    const sv = pendingSafetyVcs[i]!;
    const asserts = sv.asserts !== null ? sv.asserts : preAsserts;
    const lines: string[] = [...baseHeader];
    for (let k = 0; k < asserts.length; k++) lines.push("(assert " + (asserts[k] as string) + ")");
    if (sv.includeFolds) {
      for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
    }
    lines.push("(assert (not " + sv.goal + "))");
    lines.push("(check-sat)");
    const pushed = pushVc(sv.name, "proof", lines);
    if (!pushed.ok) return pushed;
  }

  // Finding 7: prove every `entry_assumes[i]` is implied by `spec`'s own `requires` before using it downstream.
  for (let i = 0; i < entryAssumeChecks.length; i++) {
    const ea = entryAssumeChecks[i] as string;
    const eaLines: string[] = [...baseHeader];
    for (let j = 0; j < preAsserts.length; j++) eaLines.push("(assert " + (preAsserts[j] as string) + ")");
    for (let j = 0; j < foldAxioms.length; j++) eaLines.push("(assert " + (foldAxioms[j] as string) + ")");
    eaLines.push("(assert (not " + ea + "))");
    eaLines.push("(check-sat)");
    const eaPush = pushVc("vc_entry_assume_" + String(i), "proof", eaLines);
    if (!eaPush.ok) return eaPush;
  }
  for (let i = 0; i < entryAssumeChecks.length; i++) {
    preAsserts.push(entryAssumeChecks[i] as string);
  }

  function lowerPost(curState: SymState): string | null {
    const ctx: LowerCtx = { ...ctxBase, curState, vars: new Map<string, string>() };
    const clauses: string[] = [];
    if (!eraseOnly) {
      for (let i = 0; i < spec.ensures.length; i++) {
        const c = lowerExprChecked(spec.ensures[i] as SpecExpr, ctx);
        if (c === null) return null;
        if (c.safe !== "true") clauses.push(c.safe);
        clauses.push(c.term);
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
    if (clauses.length === 0) return "true";
    return clauses.length === 1 ? (clauses[0] as string) : "(and " + clauses.join(" ") + ")";
  }

  function lowerInv(inv: HintInvariant, curState: SymState): LoweredExpr | null {
    const ctx: LowerCtx = { ...ctxBase, curState, vars: new Map<string, string>() };
    return lowerExprChecked(inv.expr, ctx);
  }

  function lowerRank(inv: HintInvariant, curState: SymState): LoweredExpr | null {
    if (inv.ranking === null) return null;
    const ctx: LowerCtx = { ...ctxBase, curState, vars: new Map<string, string>() };
    return lowerExprChecked(inv.ranking, ctx);
  }

  // Soundness (Finding 4): callee summaries ONLY come from verified/proved callees passed via `options.verifiedCallees`,
  // never from untrusted `proof.json` hints, and EVERY callee summary is checked non-vacuous (`sat`).
  const calleeByTarget = new Map<number, CalleeSummaryHint>();
  if (options !== undefined && options.verifiedCallees !== undefined) {
    for (let i = 0; i < options.verifiedCallees.length; i++) {
      const cs = options.verifiedCallees[i] as CalleeSummaryHint;
      calleeByTarget.set(cs.target, cs);
      // Only add callee clobbers to `writtenGprs`/`writtenVecRegs` if a `call`/branch to `cs.target`
      // can actually reach a cutpoint (so a post-loop tail-call epilogue doesn't poison loop-head state).
      let callCanReachCut = false;
      for (let k = 0; k < decoded.insns.length; k++) {
        const di = decoded.insns[k] as DecodedInsn;
        if (di.branchTarget === cs.target && (canReachCutpoint.size === 0 || canReachCutpoint.has(di.offset))) {
          callCanReachCut = true;
          break;
        }
      }
      if (callCanReachCut) {
        for (let j = 0; j < cs.clobbers.length; j++) {
          const cl = cs.clobbers[j] as string;
          const info = lookupSubReg(cl);
          if (info !== null) writtenGprs.add(info.base);
          const vi = parseVecRegIndex(cl);
          if (vi >= 0) {
            writtenVecRegs.add(vi);
            readOnlyVecSplats.delete(vi);
          }
        }
      }
      // Emit mandatory callee non-vacuity VC (`sat`) over fresh pre/post call-site states.
      const cPre = freshState("cpre_" + String(i), 0, nextSym, termBudget);
      // Pinning pre-call memory to `s0_mem` is strictly stronger for `sat` non-vacuity and avoids redundant array quantifiers.
      cPre.st.mem = entry.st.mem;
      const cPost = cloneState(cPre.st);
      const cPreDecls = cPre.decls.filter((d) => !d.startsWith("(declare-const cpre_" + String(i) + "_mem "));
      const cNvLines: string[] = [...baseHeader, ...cPreDecls];
      cNvLines.push("(assert (= " + (cPre.st.regs.get("rsp") as string) + " s0_rsp))");
      for (let j = 0; j < preAsserts.length; j++) cNvLines.push("(assert " + (preAsserts[j] as string) + ")");
      for (let j = 0; j < foldNonVacuityAxioms.length; j++) cNvLines.push("(assert " + (foldNonVacuityAxioms[j] as string) + ")");
      const cApplied = applyCalleeSummary(cPost, cs, ctxBase, !cs.tailCall, 0, null);
      if (!cApplied.ok) return cApplied;
      const annotateFrameForall = (expr: string): string => {
        const m = expr.match(/^\(forall \(\((fa_\d+) \(_ BitVec 64\)\)\) (\(=> .*?\(= \(select (\w+) \1\) \(select \w+ \1\)\)\))\)$/);
        if (m !== null) {
          return "(forall ((" + (m[1] as string) + " (_ BitVec 64))) (! " + (m[2] as string) + " :pattern ((select " + (m[3] as string) + " " + (m[1] as string) + "))))";
        }
        const mq = expr.match(/^\(forall \(\((qv_\d+) \(_ BitVec 64\)\)\) (\(=> .*?\(= (\(select \w+ \(bvadd \w+ \1\)\)) \(select \w+ \(bvadd \w+ \1\)\)\)\))\)$/);
        if (mq !== null) {
          return "(forall ((" + (mq[1] as string) + " (_ BitVec 64))) (! " + (mq[2] as string) + " :pattern (" + (mq[3] as string) + ")))";
        }
        return expr;
      };
      for (let j = 0; j < cPost.undefDecls.length; j++) cNvLines.push(cPost.undefDecls[j] as string);
      for (let j = 0; j < cPost.safetyObligations.length; j++) cNvLines.push("(assert " + annotateFrameForall(cPost.safetyObligations[j] as string) + ")");
      for (let j = 0; j < cPost.path.length; j++) cNvLines.push("(assert " + annotateFrameForall(cPost.path[j] as string) + ")");
      // Fast sound SAT witness candidate: pinning post-call memory to `s0_mem` and call-site `rdi/rsi`
      // to `(s0_rdi, 0)` strictly strengthens the formula, so `sat` here mathematically proves non-vacuity.
      const cNvFastWitness: string[] = [
        ...cNvLines,
        "(assert (= cpre_" + String(i) + "_rdi s0_rdi))",
        "(assert (= cpre_" + String(i) + "_rsi #x0000000000000000))",
        "(assert (= s0_rsi #x0000000000000000))",
        "(assert (= " + cPost.mem + " s0_mem))",
        "(check-sat)",
      ];
      cNvLines.push("(check-sat)");
      const cNvPush = pushVc("vc_callee_non_vacuity_" + String(i), "non_vacuity", cNvLines, [cNvFastWitness]);
      if (!cNvPush.ok) return cNvPush;
    }
  }
  // Soundness: derive call vs tail-call edge kind from decoded instructions and reject any CLI flag mismatch.
  if (calleeByTarget.size > 0) {
    for (let i = 0; i < decoded.insns.length; i++) {
      const di = decoded.insns[i] as DecodedInsn;
      if (di.branchTarget === null) continue;
      const cs = calleeByTarget.get(di.branchTarget);
      if (cs === undefined) continue;
      if (di.opName === "call" && cs.tailCall) {
        return {
          ok: false,
          code: "prove-callee-edge-mismatch",
          message: `direct call to 0x${di.branchTarget.toString(16)} at 0x${di.offset.toString(16)} cannot use --callee-tail; use --callee`,
        };
      }
      if ((di.opName === "jmp" || di.opName === "jcc") && (di.branchTarget < 0 || di.branchTarget >= bytes.length) && !cs.tailCall) {
        return {
          ok: false,
          code: "prove-callee-edge-mismatch",
          message: `tail jump to 0x${di.branchTarget.toString(16)} at 0x${di.offset.toString(16)} cannot use --callee; use --callee-tail`,
        };
      }
    }
  }
  const calleeCtx: CalleeExecCtx | null = calleeByTarget.size > 0 ? { byTarget: calleeByTarget, baseCtx: ctxBase } : null;

  function emitPreCallVcs(
    vcPrefix: string,
    preCalls: readonly PreCallObligation[],
    extraDecls: readonly string[],
    preInv: string | null,
  ): { ok: true } | { ok: false; code: string; message: string } {
    for (let i = 0; i < preCalls.length; i++) {
      const pc = preCalls[i] as PreCallObligation;
      const pcGoal = pc.goals.length === 1 ? (pc.goals[0] as string) : "(and " + pc.goals.join(" ") + ")";
      const liveSsa = pruneReachableSsa(pc.ssaDefs, [...pc.path, pcGoal]);
      const liveDecls: string[] = [];
      const liveDefs: string[] = [];
      for (let k = 0; k < liveSsa.length; k++) {
        const sd = liveSsa[k] as SsaDef;
        liveDecls.push(sd.decl);
        liveDefs.push(sd.def);
      }
      const needsFolds = foldInfos.length > 0 && pcGoal.indexOf("fold_") >= 0;
      const headerDecls = [...baseHeader, ...extraDecls, ...pc.undefDecls, ...liveDecls];
      const lines: string[] = [...headerDecls];
      for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
      if (needsFolds) {
        for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
      }
      if (preInv !== null) lines.push("(assert " + preInv + ")");
      for (let k = 0; k < liveDefs.length; k++) lines.push("(assert " + (liveDefs[k] as string) + ")");
      for (let k = 0; k < pc.path.length; k++) lines.push("(assert " + (pc.path[k] as string) + ")");
      lines.push("(assert (not " + pcGoal + "))");
      lines.push("(check-sat)");

      // Sound per-conjunct QF_AUFBV weakening for pre-call VCs.
      let qfParts: string[][] | undefined = undefined;
      if (pcGoal.indexOf("(exists ") < 0) {
        const hypQf: string[] = [];
        const hypFa: { varName: string; body: string }[] = [];
        let okPre = true;
        if (preInv !== null) {
          const preCjs = splitTopAnds(preInv);
          for (let k = 0; k < preCjs.length; k++) {
            const cj = preCjs[k] as string;
            if (cj.indexOf("(forall ((fa_") === 0) {
              const p = parseQuantBv64At(cj, 0);
              if (p !== null && p.endIdx === cj.length - 1) hypFa.push({ varName: p.varName, body: p.body });
            } else if (cj.indexOf("(forall ") < 0 && cj.indexOf("(exists ") < 0) {
              hypQf.push(cj);
            }
          }
        }
        for (let k = 0; k < pc.path.length; k++) {
          const pk = pc.path[k] as string;
          if (pk.indexOf("(forall ((fa_") === 0) {
            const p = parseQuantBv64At(pk, 0);
            if (p !== null && p.endIdx === pk.length - 1) hypFa.push({ varName: p.varName, body: p.body });
          } else if (pk.indexOf("(forall ") < 0 && pk.indexOf("(exists ") < 0) {
            hypQf.push(pk);
          }
        }
        const pushSelectInstsPc = (out: string[], scan: string): void => {
          if (hypFa.length === 0) return;
          const seen = new Set<string>();
          let pos = 0;
          let cnt = 0;
          while (pos < scan.length && cnt < 64) {
            const idx = scan.indexOf("(select ", pos);
            if (idx < 0) break;
            const end = findMatchingParenSmt(scan, idx);
            if (end < 0) break;
            const sp1 = scan.indexOf(" ", idx + 8);
            if (sp1 > 0 && sp1 < end) {
              const memNm = scan.slice(idx + 8, sp1).trim();
              const addr = scan.slice(sp1 + 1, end).trim();
              if (memNm !== "s0_mem" && addr.length > 0 && addr.indexOf("(forall") < 0 && !seen.has(addr)) {
                seen.add(addr);
                for (let fi = 0; fi < hypFa.length; fi++) {
                  const hf = hypFa[fi] as { varName: string; body: string };
                  out.push("(assert " + substSmtSymbol(hf.body, hf.varName, addr) + ")");
                }
                cnt += 1;
              }
            }
            pos = idx + 8;
          }
        };
        const extractStoreAddrs = (memDef: string): string[] => {
          const addrs: string[] = [];
          const eqIdx = memDef.indexOf("(store ");
          if (eqIdx < 0) return addrs;
          let cur = memDef.slice(eqIdx, memDef.length - 1).trim();
          while (cur.startsWith("(store ")) {
            const innerStart = 7;
            const innerEnd = cur.charCodeAt(innerStart) === 0x28
              ? findMatchingParenSmt(cur, innerStart) + 1
              : cur.indexOf(" ", innerStart);
            if (innerEnd <= innerStart) break;
            let addrStart = innerEnd;
            while (addrStart < cur.length && cur.charCodeAt(addrStart) === 0x20) addrStart += 1;
            const addrEnd = cur.charCodeAt(addrStart) === 0x28
              ? findMatchingParenSmt(cur, addrStart) + 1
              : cur.indexOf(" ", addrStart);
            if (addrEnd <= addrStart) break;
            addrs.push(cur.slice(addrStart, addrEnd).trim());
            cur = cur.slice(innerStart, innerEnd).trim();
          }
          return addrs;
        };
        const builtParts: string[][] = [];
        for (let g = 0; g < pc.goals.length; g++) {
          const gj = pc.goals[g] as string;
          if (gj.indexOf("(forall ") >= 0) {
            const parsed = parseQuantBv64At(gj, 0);
            if (parsed === null || parsed.endIdx !== gj.length - 1) { okPre = false; break; }
            const sk = "sk_pc_" + String(g);
            const bodyInst = substSmtSymbol(parsed.body, parsed.varName, sk);
            const part: string[] = ["(set-logic QF_AUFBV)", ...headerDecls, "(declare-const " + sk + " (_ BitVec 64))"];
            for (let k = 0; k < preAsserts.length; k++) part.push("(assert " + (preAsserts[k] as string) + ")");
            const keptHypQf: string[] = [];
            for (let k = 0; k < hypQf.length; k++) {
              const hq = hypQf[k] as string;
              if (hq.indexOf("fold_") >= 0 || hq.indexOf("#x0101010101010101") >= 0 || hq.indexOf("#x00000000000000ff") >= 0 || hq.indexOf("(bvshl ") >= 0) continue;
              keptHypQf.push(hq);
              part.push("(assert " + hq + ")");
            }
            const keptDefs: string[] = [];
            const storeAddrs: string[] = [];
            for (let k = 0; k < liveDefs.length; k++) {
              const df = liveDefs[k] as string;
              if (
                df.indexOf("(ite tb_") >= 0 ||
                df.indexOf("zero_extend 56") >= 0 ||
                (df.startsWith("(= tb_") && df.indexOf("(select ") >= 0) ||
                (df.indexOf("(concat ") >= 0 && df.indexOf("(select ") >= 0)
              ) {
                continue;
              }
              keptDefs.push(df);
              part.push("(assert " + df + ")");
              if (df.indexOf("(store ") >= 0) {
                const sa = extractStoreAddrs(df);
                for (let si = 0; si < sa.length; si++) storeAddrs.push(sa[si] as string);
              }
            }
            let usedCleanArrayPart = false;
            if (storeAddrs.length > 0 && bodyInst.startsWith("(=> ")) {
              const condStart = 4;
              const condEnd = bodyInst.charCodeAt(condStart) === 0x28
                ? findMatchingParenSmt(bodyInst, condStart) + 1
                : bodyInst.indexOf(" ", condStart);
              const selIdx = bodyInst.indexOf("(select ", condEnd);
              if (condEnd > condStart && selIdx > condEnd) {
                const selEnd = findMatchingParenSmt(bodyInst, selIdx);
                const sp1 = bodyInst.indexOf(" ", selIdx + 8);
                if (selEnd > sp1 && sp1 > 0) {
                  const rangeCond = bodyInst.slice(condStart, condEnd).trim();
                  const readAddr = bodyInst.slice(sp1 + 1, selEnd).trim();
                  // Strengthen to just `(bvult sk_pc len)` when `rangeCond` is `(and (bvule lo sk_pc) (bvult sk_pc len))`,
                  // eliminating unrelated loop-pointer arithmetic from pure-BV disjointness lemmas (~40ms vs 75s!).
                  let bvCond = rangeCond;
                  if (rangeCond.startsWith("(and ") && rangeCond.endsWith(")")) {
                    const rcCjs = splitTopAnds(rangeCond);
                    const ultCj = rcCjs.find((c) => c.startsWith("(bvult " + sk + " "));
                    if (ultCj !== undefined) bvCond = ultCj;
                  }
                  const bvDecls: string[] = [];
                  for (let k = 0; k < headerDecls.length; k++) {
                    const d = headerDecls[k] as string;
                    if (d.indexOf("(Array ") >= 0 || d.indexOf("declare-fun fold_") >= 0) continue;
                    bvDecls.push(d);
                  }
                  const bvBase: string[] = ["(set-logic QF_BV)", ...bvDecls, "(declare-const " + sk + " (_ BitVec 64))"];
                  const pushBvFiltered = (out: string[], e: string, dropRsp: boolean): void => {
                    if (e.indexOf("(select ") >= 0 || e.indexOf("(store ") >= 0 || e.indexOf("_mem") >= 0 || e.indexOf("fold_") >= 0 || e.indexOf("(forall ") >= 0 || e.indexOf("(exists ") >= 0) return;
                    if (dropRsp && e.indexOf("s0_rsp") >= 0) return;
                    out.push("(assert " + e + ")");
                  };
                  const bvNoRsp: string[] = [...bvBase];
                  const bvWithRsp: string[] = [...bvBase];
                  const relSsaNoRsp = pruneReachableSsa(pc.ssaDefs, [bvCond, readAddr, ...storeAddrs]);
                  for (let k = 0; k < preAsserts.length; k++) {
                    pushBvFiltered(bvNoRsp, preAsserts[k] as string, true);
                    pushBvFiltered(bvWithRsp, preAsserts[k] as string, false);
                  }
                  for (let k = 0; k < relSsaNoRsp.length; k++) {
                    pushBvFiltered(bvNoRsp, (relSsaNoRsp[k] as SsaDef).def, true);
                    pushBvFiltered(bvWithRsp, (relSsaNoRsp[k] as SsaDef).def, false);
                  }
                  const provedLemmas: string[] = [];
                  for (let si = 0; si < storeAddrs.length; si++) {
                    const sa = storeAddrs[si] as string;
                    const lem = "(=> " + bvCond + " (not (= " + readAddr + " " + sa + ")))";
                    const pSi = sa.indexOf("s0_rsp") >= 0 ? [...bvWithRsp] : [...bvNoRsp];
                    pSi.push("(assert (not " + lem + "))");
                    pSi.push("(check-sat)");
                    builtParts.push(pSi);
                    provedLemmas.push(lem);
                  }
                  const faInsts: string[] = [];
                  for (let fi = 0; fi < hypFa.length; fi++) {
                    const hf = hypFa[fi] as { varName: string; body: string };
                    const inst = substSmtSymbol(hf.body, hf.varName, readAddr);
                    faInsts.push(inst);
                    if (inst.startsWith("(=> ")) {
                      const gStart = 4;
                      const gEnd = inst.charCodeAt(gStart) === 0x28
                        ? findMatchingParenSmt(inst, gStart) + 1
                        : inst.indexOf(" ", gStart);
                      if (gEnd > gStart) {
                        const faGuard = inst.slice(gStart, gEnd).trim();
                        if (faGuard.indexOf("(select ") < 0 && faGuard.indexOf("_mem") < 0) {
                          const gLem = "(=> " + bvCond + " " + faGuard + ")";
                          const pG = [...bvWithRsp, "(assert (not " + gLem + "))", "(check-sat)"];
                          builtParts.push(pG);
                          provedLemmas.push(gLem);
                        }
                      }
                    }
                  }
                  const arrPart: string[] = ["(set-logic QF_AUFBV)", ...headerDecls, "(declare-const " + sk + " (_ BitVec 64))"];
                  for (let k = 0; k < keptDefs.length; k++) {
                    const df = keptDefs[k] as string;
                    if (df.indexOf("(store ") >= 0) arrPart.push("(assert " + df + ")");
                  }
                  for (let k = 0; k < provedLemmas.length; k++) arrPart.push("(assert " + (provedLemmas[k] as string) + ")");
                  for (let k = 0; k < faInsts.length; k++) arrPart.push("(assert " + (faInsts[k] as string) + ")");
                  arrPart.push("(assert (not " + bodyInst + "))");
                  arrPart.push("(check-sat)");
                  builtParts.push(arrPart);
                  usedCleanArrayPart = true;
                }
              }
            }
            if (!usedCleanArrayPart) {
              for (let fi = 0; fi < hypFa.length; fi++) {
                const hf = hypFa[fi] as { varName: string; body: string };
                part.push("(assert " + substSmtSymbol(hf.body, hf.varName, sk) + ")");
              }
              pushSelectInstsPc(part, bodyInst);
              part.push("(assert (not " + bodyInst + "))");
              part.push("(check-sat)");
              builtParts.push(part);
            }
          } else {
            if (needsFolds && gj.indexOf("fold_") >= 0) {
              const foldParts = buildFoldQfWeakeningLines(headerDecls, preAsserts, foldInfos, preInv, liveDefs, pc.path, gj);
              if (foldParts !== null && foldParts.length > 0) {
                for (let fp = 0; fp < foldParts.length; fp++) builtParts.push(foldParts[fp] as string[]);
                continue;
              }
            }
            const part: string[] = ["(set-logic QF_AUFBV)", ...headerDecls];
            for (let k = 0; k < preAsserts.length; k++) part.push("(assert " + (preAsserts[k] as string) + ")");
            if (needsFolds && gj.indexOf("fold_") >= 0) {
              for (let f = 0; f < foldInfos.length; f++) {
                part.push("(assert " + (foldInfos[f] as FoldAxiomInfo).baseAssert + ")");
              }
            }
            const isRspByteEq = gj.indexOf("s0_rsp") >= 0 && gj.indexOf("(select ") >= 0 && gj.indexOf("fold_") < 0;
            if (isRspByteEq) {
              // Return-address byte preservation check: only keep store definitions and address defs (drop SIMD value defs).
              for (let k = 0; k < liveDefs.length; k++) {
                const df = liveDefs[k] as string;
                if (df.indexOf("(store ") >= 0 || (df.indexOf("(select ") < 0 && df.indexOf("(ite tb_") < 0 && df.indexOf("zero_extend 56") < 0)) {
                  part.push("(assert " + df + ")");
                }
              }
              pushSelectInstsPc(part, gj);
            } else {
              for (let k = 0; k < hypQf.length; k++) part.push("(assert " + (hypQf[k] as string) + ")");
              for (let k = 0; k < liveDefs.length; k++) part.push("(assert " + (liveDefs[k] as string) + ")");
              pushSelectInstsPc(part, gj + " " + liveDefs.join(" "));
            }
            part.push("(assert (not " + gj + "))");
            part.push("(check-sat)");
            builtParts.push(part);
          }
        }
        if (okPre && builtParts.length > 0) qfParts = builtParts;
      }
      const pushed = pushVc(vcPrefix + "_precall_" + String(i), "proof", lines, qfParts);
      if (!pushed.ok) return pushed;
    }
    return { ok: true };
  }

  function memAccessInBoundsExpr(addr: string, lenTerm: string, kind: "read" | "write"): string {
    const regs = kind === "read" ? readRegions : writeRegions;
    if (regs.length === 0) return "false";
    const endAddr = "(bvadd " + addr + " " + lenTerm + ")";
    const nonWrap = "(bvuge " + endAddr + " " + addr + ")";
    const clauses: string[] = [];
    for (let r = 0; r < regs.length; r++) {
      const rg = regs[r] as { lo: string; hi: string; nonNull?: string };
      const inSpan = "(and (bvuge " + addr + " " + rg.lo + ") (bvule " + endAddr + " " + rg.hi + "))";
      clauses.push(rg.nonNull !== undefined ? "(and (not (= " + rg.nonNull + " " + bv64Int(0) + ")) " + inSpan + ")" : inSpan);
    }
    const inAny = clauses.length === 1 ? (clauses[0] as string) : "(or " + clauses.join(" ") + ")";
    return "(and " + nonWrap + " " + inAny + ")";
  }

  function emitMemBoundsVcs(
    vcPrefix: string,
    memChecks: readonly MemAccessObligation[],
    extraDecls: readonly string[],
    preInv: string | null,
  ): { ok: true } | { ok: false; code: string; message: string } {
    if (memChecks.length === 0) return { ok: true };
    const groups: {
      undefDecls: string[];
      ssaDefs: SsaDef[];
      path: string[];
      goals: string[];
    }[] = [];
    const groupIdxByKey = new Map<string, number>();
    for (let i = 0; i < memChecks.length; i++) {
      const mc = memChecks[i] as MemAccessObligation;
      const goalTerm = memAccessInBoundsExpr(mc.addr, mc.len, mc.kind);
      const key = mc.path.join("\n");
      const existing = groupIdxByKey.get(key);
      if (existing !== undefined) {
        const g = groups[existing] as (typeof groups)[number];
        if (mc.undefDecls.length > g.undefDecls.length) g.undefDecls = mc.undefDecls;
        if (mc.ssaDefs.length > g.ssaDefs.length) g.ssaDefs = mc.ssaDefs;
        if (g.goals.indexOf(goalTerm) < 0) g.goals.push(goalTerm);
      } else {
        groupIdxByKey.set(key, groups.length);
        groups.push({
          undefDecls: mc.undefDecls,
          ssaDefs: mc.ssaDefs,
          path: mc.path,
          goals: [goalTerm],
        });
      }
    }
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i] as (typeof groups)[number];
      const goal = g.goals.length === 1 ? (g.goals[0] as string) : "(and " + g.goals.join(" ") + ")";
      const liveSsa = pruneReachableSsa(g.ssaDefs, [...g.path, goal]);
      const liveDecls: string[] = [];
      const liveDefs: string[] = [];
      for (let k = 0; k < liveSsa.length; k++) {
        const sd = liveSsa[k] as SsaDef;
        liveDecls.push(sd.decl);
        liveDefs.push(sd.def);
      }
      const headerDecls = [...baseHeader, ...extraDecls, ...g.undefDecls, ...liveDecls];
      const lines: string[] = [...headerDecls];
      for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
      if (preInv !== null) lines.push("(assert " + preInv + ")");
      for (let k = 0; k < liveDefs.length; k++) lines.push("(assert " + (liveDefs[k] as string) + ")");
      for (let k = 0; k < g.path.length; k++) lines.push("(assert " + (g.path[k] as string) + ")");
      lines.push("(assert (not " + goal + "))");
      lines.push("(check-sat)");

      let qfParts: string[][] | undefined = undefined;
      if (goal.indexOf("(select ") < 0 && goal.indexOf("_mem") < 0 && goal.indexOf("fold_") < 0) {
        const bvDecls: string[] = [];
        for (let k = 0; k < headerDecls.length; k++) {
          const d = headerDecls[k] as string;
          if (d.indexOf("(Array ") >= 0 || d.indexOf("declare-fun fold_") >= 0) continue;
          bvDecls.push(d);
        }
        const bvPart: string[] = ["(set-logic QF_BV)", ...bvDecls];
        const pushBvAssert = (expr: string): void => {
          if (
            expr.indexOf("(forall ") >= 0 ||
            expr.indexOf("(exists ") >= 0 ||
            expr.indexOf("(select ") >= 0 ||
            expr.indexOf("(store ") >= 0 ||
            expr.indexOf("_mem") >= 0 ||
            expr.indexOf("fold_") >= 0
          ) {
            return;
          }
          bvPart.push("(assert " + expr + ")");
        };
        for (let k = 0; k < preAsserts.length; k++) pushBvAssert(preAsserts[k] as string);
        if (preInv !== null) {
          const cjs = splitTopAnds(preInv);
          for (let k = 0; k < cjs.length; k++) pushBvAssert(cjs[k] as string);
        }
        const goalOnlySsa = pruneReachableSsa(
          g.ssaDefs,
          [goal, ...g.path.filter((p) => p.indexOf("(select ") < 0 && p.indexOf("(store ") < 0 && p.indexOf("_mem") < 0 && p.indexOf("(forall ") < 0 && p.indexOf("(exists ") < 0)],
        );
        for (let k = 0; k < goalOnlySsa.length; k++) pushBvAssert((goalOnlySsa[k] as SsaDef).def);
        for (let k = 0; k < g.path.length; k++) pushBvAssert(g.path[k] as string);
        bvPart.push("(assert (not " + goal + "))");
        bvPart.push("(check-sat)");
        qfParts = [bvPart];
      }
      const pushed = pushVc(vcPrefix + "_mem_bounds_" + String(i), "proof", lines, qfParts);
      if (!pushed.ok) return pushed;
    }
    return { ok: true };
  }

  // Entry VCs: 0 -> {cutpoints, ret}
  const entryRun = runAcyclic(insnMap, bytes, entry.st, stopOffsets, exitOffsets, calleeCtx);
  if (!entryRun.ok) return entryRun;

  // Sound propagation of loop-invariant vector registers initialized in the prologue
  // (e.g. `vpxord zmm0, zmm0, zmm0` or `vpbroadcastb ymm4, xmm4` before the first loop cutpoint):
  // propagate to every cutpoint `off` when every entry path reaching any cutpoint has identical lanes
  // AND no instruction at offset >= firstCutpoint writes that vec reg!
  const firstCutOff = hints !== null && hints.invariants.length > 0
    ? Math.min(...hints.invariants.map((iv) => iv.offset))
    : -1;
  const prologueVecRegs = new Map<number, string[]>();
  const prologueEntryExits = entryRun.exits.filter((ex) => ex.loc.kind === "at");
  if (firstCutOff >= 0 && prologueEntryExits.length > 0) {
    const writtenAfterPrologue = new Set<number>();
    for (let k = 0; k < decoded.insns.length; k++) {
      const di = decoded.insns[k] as DecodedInsn;
      if (reachableFromCutpoint.has(di.offset) && canReachCutpoint.has(di.offset)) {
        addInsnWrittenVecs(di, writtenAfterPrologue, calleeByTarget);
      }
    }
    const firstEx = prologueEntryExits[0] as SymState;
    for (const [vIdx, lanes] of firstEx.vecLanes) {
      if (writtenAfterPrologue.has(vIdx)) continue;
      let sameOnAll = true;
      for (let ei = 1; ei < prologueEntryExits.length; ei++) {
        const ol = (prologueEntryExits[ei] as SymState).vecLanes.get(vIdx);
        if (ol === undefined || ol.length !== lanes.length) { sameOnAll = false; break; }
        for (let li = 0; li < lanes.length; li++) {
          if (ol[li] !== lanes[li]) { sameOnAll = false; break; }
        }
        if (!sameOnAll) break;
      }
      if (sameOnAll) prologueVecRegs.set(vIdx, lanes.slice());
    }
  }
  const entryVecAtCut = new Map<number, Map<number, string[]>>();
  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as SymState;
    if (ex.loc.kind !== "at") continue;
    const cutOff = ex.loc.offset;
    const prevMap = entryVecAtCut.get(cutOff);
    if (prevMap === undefined) {
      const m = new Map<number, string[]>();
      for (const [vi, lanes] of ex.vecLanes) m.set(vi, lanes.slice());
      entryVecAtCut.set(cutOff, m);
    } else {
      for (const [vi, lanes] of prevMap) {
        const other = ex.vecLanes.get(vi);
        if (other === undefined || other.length !== lanes.length) {
          prevMap.delete(vi);
        } else {
          for (let l = 0; l < lanes.length; l++) {
            if (other[l] !== lanes[l]) {
              prevMap.delete(vi);
              break;
            }
          }
        }
      }
    }
  }
  // Sound propagation of constant prologue `rsp` when `rsp` is modified only in prologue/epilogue
  // (e.g. `push rax; push rcx; <loop>; pop rcx; pop rax; ret`) and never on any path that can reach a cutpoint.
  let prologueRsp: string | null = null;
  let prologueRspSsa: SsaDef[] = [];
  if (firstCutOff >= 0 && prologueEntryExits.length > 0 && writtenGprs.has("rsp")) {
    let rspWrittenInLoop = false;
    for (let k = 0; k < decoded.insns.length; k++) {
      const di = decoded.insns[k] as DecodedInsn;
      if (reachableFromCutpoint.has(di.offset) && canReachCutpoint.has(di.offset)) {
        if (
          di.opName === "push" ||
          di.opName === "pop" ||
          (di.dstReg !== null && lookupSubReg(di.dstReg)?.base === "rsp") ||
          di.writesRegs.some((w) => lookupSubReg(w)?.base === "rsp")
        ) {
          rspWrittenInLoop = true;
          break;
        }
      }
    }
    if (!rspWrittenInLoop) {
      const firstEx = prologueEntryExits[0] as SymState;
      const r0 = firstEx.regs.get("rsp") as string;
      let sameRsp = true;
      for (let ei = 1; ei < prologueEntryExits.length; ei++) {
        if ((prologueEntryExits[ei] as SymState).regs.get("rsp") !== r0) {
          sameRsp = false;
          break;
        }
      }
      if (sameRsp) {
        prologueRsp = r0;
        prologueRspSsa = pruneReachableSsa(firstEx.ssaDefs, [r0]);
      }
    }
  }
  const entryPrePush = emitPreCallVcs("vc_entry", entryRun.preCalls, [], null);
  if (!entryPrePush.ok) return entryPrePush;
  const entryMemPush = emitMemBoundsVcs("vc_entry", entryRun.memChecks, [], null);
  if (!entryMemPush.ok) return entryMemPush;
  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as SymState;
    let goal: string | null = null;
    let tag = "ret";
    if (ex.loc.kind === "returned") {
      goal = lowerPost(ex);
    } else {
      const dstOff = ex.loc.offset;
      const inv = invByOffset.get(dstOff);
      if (inv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at 0x${dstOff.toString(16)}` };
      const invLowered = lowerInv(inv, ex);
      goal = invLowered === null ? null : andSafe([invLowered.safe, invLowered.term]);
      tag = "inv_" + dstOff.toString(16);
    }
    if (goal === null) {
      return termBudget.remaining < 0
        ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on entry_${String(i)}_${tag}` }
        : { ok: false, code: "prove-lower-error", message: `cannot lower goal for entry_${String(i)}_${tag}` };
    }
    if (ex.safetyObligations.length > 0) {
      goal = "(and " + ex.safetyObligations.join(" ") + " " + goal + ")";
    }
    const liveSsa = pruneReachableSsa(ex.ssaDefs, [...ex.path, goal]);
    const liveDecls: string[] = [];
    const liveDefs: string[] = [];
    for (let k = 0; k < liveSsa.length; k++) {
      const sd = liveSsa[k] as SsaDef;
      liveDecls.push(sd.decl);
      liveDefs.push(sd.def);
    }
    const lines: string[] = [...baseHeader, ...ex.undefDecls, ...liveDecls];
    for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
    // Omit unused quantified `foldAxioms` when neither `goal` nor any live SSA definition mentions `fold_`,
    // avoiding Z3 MBQI timeouts on refutable counterexamples with unrelated callee fold postconditions.
    const vcUsesFolds =
      foldAxioms.length > 0 &&
      (goal.indexOf("fold_") >= 0 || liveDefs.some((d) => d.indexOf("fold_") >= 0));
    if (vcUsesFolds) {
      for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
    }
    for (let k = 0; k < liveDefs.length; k++) lines.push("(assert " + (liveDefs[k] as string) + ")");
    for (let k = 0; k < ex.path.length; k++) {
      const pk = ex.path[k] as string;
      if (!vcUsesFolds && pk.indexOf("fold_") >= 0) continue;
      lines.push("(assert " + pk + ")");
    }
    lines.push("(assert (not " + goal + "))");
    lines.push("(check-sat)");
    const qfLines =
      vcUsesFolds && foldInfos.length > 0
        ? buildFoldQfWeakeningLines([...baseHeader, ...ex.undefDecls, ...liveDecls], preAsserts, foldInfos, null, liveDefs, ex.path, goal)
        : buildQuantQfWeakeningLines([...baseHeader, ...ex.undefDecls], preAsserts, null, liveSsa, ex.path, goal, ptrBases);
    const pushed = pushVc("vc_entry_" + String(i) + "_" + tag, "proof", lines, qfLines ?? undefined);
    if (!pushed.ok) return pushed;
  }

  // Cutpoint / loop VCs: first symbolically execute all cutpoints to build the cutpoint CFG,
  // compute SCCs, and require strict ranking decrease on EVERY cyclic edge (including multi-cutpoint cycles).
  if (hints !== null && hints.invariants.length > 0) {
    type CutRun = {
      inv: HintInvariant;
      lpDecls: string[];
      preInv: string;
      preRank: LoweredExpr | null;
      exits: SymState[];
      preCalls: PreCallObligation[];
      memChecks: MemAccessObligation[];
    };
    const cutRuns: CutRun[] = [];
    const cutNodes: number[] = [];
    const adj = new Map<number, Set<number>>();

    for (let h = 0; h < hints.invariants.length; h++) {
      const inv = hints.invariants[h] as HintInvariant;
      const lp = freshState("sl_" + inv.offset.toString(16), inv.offset, nextSym, termBudget);
      // Any GPR never written by any instruction in the routine is provably equal to its entry value.
      for (let g = 0; g < REG64_LIST.length; g++) {
        const gr = REG64_LIST[g] as string;
        if (!writtenGprs.has(gr)) {
          lp.st.regs.set(gr, entry.st.regs.get(gr) as string);
        }
      }
      if (prologueRsp !== null) {
        lp.st.regs.set("rsp", prologueRsp);
        for (let ni = 0; ni < prologueRspSsa.length; ni++) lp.st.ssaDefs.push(prologueRspSsa[ni] as SsaDef);
      }
      for (const [vIdx, lanes] of readOnlyVecSplats) {
        lp.st.vecLanes.set(vIdx, lanes.slice());
      }
      for (const [vIdx, lanes] of prologueVecRegs) {
        if (!lp.st.vecLanes.has(vIdx)) {
          lp.st.vecLanes.set(vIdx, lanes.slice());
          const firstEx = prologueEntryExits[0] as SymState;
          const needed = pruneReachableSsa(firstEx.ssaDefs, lanes);
          for (let ni = 0; ni < needed.length; ni++) lp.st.ssaDefs.push(needed[ni] as SsaDef);
        }
      }
      const cutEntryVecs = entryVecAtCut.get(inv.offset);
      if (cutEntryVecs !== undefined) {
        // Only propagate vector regs that are never written by any instruction at offset >= inv.offset.
        const writtenFromHere = new Set<number>();
        for (let k = 0; k < decoded.insns.length; k++) {
          const di = decoded.insns[k] as DecodedInsn;
          if (reachableFromCutpoint.has(di.offset) && canReachCutpoint.has(di.offset)) {
            addInsnWrittenVecs(di, writtenFromHere, calleeByTarget);
          }
        }
        const propagatedTerms: string[] = [];
        for (const [vIdx, lanes] of cutEntryVecs) {
          if (!writtenFromHere.has(vIdx) && !lp.st.vecLanes.has(vIdx)) {
            lp.st.vecLanes.set(vIdx, lanes.slice());
            for (let li = 0; li < lanes.length; li++) propagatedTerms.push(lanes[li] as string);
          }
        }
        if (propagatedTerms.length > 0 && entryRun.exits.length > 0) {
          // Copy any prologue SSA definitions referenced by propagated read-only vector lanes.
          const firstEntryToCut = entryRun.exits.find((ex) => ex.loc.kind === "at" && ex.loc.offset === inv.offset);
          if (firstEntryToCut !== undefined) {
            const needed = pruneReachableSsa(firstEntryToCut.ssaDefs, propagatedTerms);
            for (let ni = 0; ni < needed.length; ni++) lp.st.ssaDefs.push(needed[ni] as SsaDef);
          }
        }
      }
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
      const lpRun = runAcyclic(insnMap, bytes, lp.st, stopOffsets, exitOffsets, calleeCtx);
      if (!lpRun.ok) return lpRun;
      const targets = new Set<number>();
      for (let i = 0; i < lpRun.exits.length; i++) {
        const ex = lpRun.exits[i] as SymState;
        if (ex.loc.kind === "at") targets.add(ex.loc.offset);
      }
      cutNodes.push(inv.offset);
      adj.set(inv.offset, targets);
      cutRuns.push({ inv, lpDecls: lp.decls, preInv: preInvLowered.term, preRank, exits: lpRun.exits, preCalls: lpRun.preCalls, memChecks: lpRun.memChecks });
    }

    const sccOf = computeCutpointSccs(cutNodes, adj);

    for (let h = 0; h < cutRuns.length; h++) {
      const cr = cutRuns[h] as CutRun;
      const inv = cr.inv;
      const srcScc = sccOf.get(inv.offset);
      const cutPrePush = emitPreCallVcs("vc_loop_" + inv.offset.toString(16), cr.preCalls, cr.lpDecls, cr.preInv);
      if (!cutPrePush.ok) return cutPrePush;
      const cutMemPush = emitMemBoundsVcs("vc_loop_" + inv.offset.toString(16), cr.memChecks, cr.lpDecls, cr.preInv);
      if (!cutMemPush.ok) return cutMemPush;
      for (let i = 0; i < cr.exits.length; i++) {
        const ex = cr.exits[i] as SymState;
        let goal: string | null = null;
        let tag = "ret";
        if (ex.loc.kind === "returned") {
          goal = lowerPost(ex);
        } else {
          const dstOff = ex.loc.offset;
          const dstInv = invByOffset.get(dstOff);
          if (dstInv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at 0x${dstOff.toString(16)}` };
          const postInvLowered = lowerInv(dstInv, ex);
          if (postInvLowered === null) {
            return termBudget.remaining < 0
              ? { ok: false, code: "prove-term-budget", message: `term size budget exceeded on invariant 0x${dstOff.toString(16)}` }
              : { ok: false, code: "prove-lower-error", message: `cannot lower invariant at 0x${dstOff.toString(16)}` };
          }
          const postInv = andSafe([
            postInvLowered.safe,
            postInvLowered.term,
            ...(prologueRsp !== null ? ["(= " + (ex.regs.get("rsp") as string) + " " + prologueRsp + ")"] : []),
          ]);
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
        if (ex.safetyObligations.length > 0) {
          goal = "(and " + ex.safetyObligations.join(" ") + " " + goal + ")";
        }
        const liveSsa = pruneReachableSsa(ex.ssaDefs, [...ex.path, goal]);
        const liveDecls: string[] = [];
        const liveDefs: string[] = [];
        for (let k = 0; k < liveSsa.length; k++) {
          const sd = liveSsa[k] as SsaDef;
          liveDecls.push(sd.decl);
          liveDefs.push(sd.def);
        }
        const lines: string[] = [...baseHeader, ...cr.lpDecls, ...ex.undefDecls, ...liveDecls];
        for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
        lines.push("(assert " + cr.preInv + ")");
        for (let k = 0; k < liveDefs.length; k++) lines.push("(assert " + (liveDefs[k] as string) + ")");
        for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
        lines.push("(assert (not " + goal + "))");
        lines.push("(check-sat)");
        const qfLines =
          foldInfos.length > 0
            ? buildFoldQfWeakeningLines([...baseHeader, ...cr.lpDecls, ...ex.undefDecls, ...liveDecls], preAsserts, foldInfos, cr.preInv, liveDefs, ex.path, goal)
            : buildQuantQfWeakeningLines([...baseHeader, ...cr.lpDecls, ...ex.undefDecls], preAsserts, cr.preInv, liveSsa, ex.path, goal, ptrBases);
        const pushed = pushVc("vc_loop_" + inv.offset.toString(16) + "_" + String(i) + "_" + tag, "proof", lines, qfLines ?? undefined);
        if (!pushed.ok) return pushed;
      }
    }
  }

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
  };
}

export function resolveParamRegBinding(
  spec: RoutineSpec,
  hints: ProofHints | null,
  paramName: string,
): { ok: true; reg: string } | { ok: false; code: string; message: string } {
  const b = buildBindings(spec, hints);
  if (!b.ok) return b;
  const reg = b.paramBindings.get(paramName);
  if (reg === undefined) {
    return { ok: false, code: "prove-callee-binding-mismatch", message: `parameter '${paramName}' has no register binding` };
  }
  return { ok: true, reg };
}

export type CalleeExpectedInputBinding = {
  calleeParam: string;
  expectedReg: string;
};

function u65ToHexStr(u: U65): string {
  const hiHex = (u.hi >>> 0).toString(16).padStart(8, "0");
  const loHex = (u.lo >>> 0).toString(16).padStart(8, "0");
  return u.bit64 !== 0 ? "0x1" + hiHex + loHex : "0x" + hiHex + loHex;
}

/**
 * Derive call-site obligation expressions for every callee scalar parameter `min`/`max` bound
 * against the callee's actual argument register (Security Review Finding 3).
 */
export function buildCalleeScalarBoundObligations(
  calleeSpec: RoutineSpec,
  calleeHints: ProofHints | null,
): { ok: true; obligations: SpecExpr[] } | { ok: false; code: string; message: string } {
  const obligations: SpecExpr[] = [];
  for (let i = 0; i < calleeSpec.params.length; i++) {
    const cp = calleeSpec.params[i] as SpecParam;
    if (cp.kind !== "int") continue;
    if (cp.min === null && cp.max === null) continue;
    const bRes = resolveParamRegBinding(calleeSpec, calleeHints, cp.name);
    if (!bRes.ok || parseExtendedParamLoc(bRes.reg) !== null) {
      return {
        ok: false,
        code: "prove-callee-binding-mismatch",
        message: bRes.ok
          ? `callee scalar parameter '${cp.name}' with min/max bounds is bound to non-GPR location '${bRes.reg}'`
          : bRes.message,
      };
    }
    if (cp.min !== null) {
      obligations.push({
        op: "cmp",
        cmpOp: "uge",
        a: { op: "reg", name: bRes.reg, sort: cp.sort },
        b: { op: "lit", sort: cp.sort, raw: u65ToHexStr(cp.min), value: cp.min, boolValue: false },
      });
    }
    if (cp.max !== null) {
      obligations.push({
        op: "cmp",
        cmpOp: "ule",
        a: { op: "reg", name: bRes.reg, sort: cp.sort },
        b: { op: "lit", sort: cp.sort, raw: u65ToHexStr(cp.max), value: cp.max, boolValue: false },
      });
    }
  }
  return { ok: true, obligations };
}

/**
 * Finding 3 + High Input-Binding Finding: Emit SMT proof VCs verifying that:
 *   1. Every callee input parameter assumed by the caller's summary adapter is bound in
 *      `calleeSpec`/`calleeHints` to the exact register the caller passes (`expectedReg`),
 *      failing closed with `prove-callee-binding-mismatch` on any disagreement.
 *   2. `calleeSpec`'s own proved `ensures` actually entails the exact guarantee claimed by the
 *      adapted call-site summary (never fabricating return/state guarantees from fold shapes alone).
 *   3. `callerSpec.requires /\ callSiteRequires` entails every precondition in `calleeSpec.requires`.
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
  }
  const cRetExprs = new Map<string, SpecExpr>();
  if (calleeHints !== null && calleeHints.retExprs !== undefined) {
    for (let i = 0; i < calleeHints.retExprs.length; i++) {
      const re = calleeHints.retExprs[i] as NonNullable<ProofHints["retExprs"]>[number];
      cRetExprs.set(re.result, re.expr);
    }
  }
  const nextSym = { n: 0 };
  const termBudget = { remaining: MAX_TERM_CHARS };
  const cEntry = freshState("ce0", 0, nextSym, termBudget);
  const cPost = freshState("ce1", 0, nextSym, termBudget);
  const cParamTerms = new Map<string, string>();
  for (let i = 0; i < calleeSpec.params.length; i++) {
    const p = calleeSpec.params[i] as SpecParam;
    const rn = cBindings.paramBindings.get(p.name);
    if (rn === undefined) return { ok: false, code: "prove-callee-summary-unentailed", message: `callee param '${p.name}' unbound` };
    const t = readReg(cEntry.st, rn);
    if (t === null) return { ok: false, code: "prove-callee-summary-unentailed", message: `callee param '${p.name}' invalid reg '${rn}'` };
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
    retBindings: cBindings.retBindings,
    retExprs: cRetExprs,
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
  const cPreLines: string[] = [];
  for (let i = 0; i < calleeSpec.requires.length; i++) {
    const rq = lowerExpr(calleeSpec.requires[i] as SpecExpr, cCtxPre);
    if (rq === null) return { ok: false, code: "prove-callee-summary-unentailed", message: "cannot lower callee requires" };
    cPreLines.push("(assert " + rq + ")");
  }
  const cEnsLines: string[] = [];
  for (let i = 0; i < calleeSpec.ensures.length; i++) {
    const en = lowerExpr(calleeSpec.ensures[i] as SpecExpr, cCtxPost);
    if (en === null) return { ok: false, code: "prove-callee-summary-unentailed", message: "cannot lower callee ensures" };
    cEnsLines.push("(assert " + en + ")");
  }
  const claimedParts: string[] = [];
  for (let i = 0; i < claimedCalleeEnsures.length; i++) {
    const cl = lowerExpr(claimedCalleeEnsures[i] as SpecExpr, cCtxPost);
    if (cl === null) return { ok: false, code: "prove-callee-summary-unentailed", message: "cannot lower claimed callee summary ensures" };
    claimedParts.push(cl);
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

  // VC 2: Prove caller's preconditions + call-site `summary.requires` entail every `calleeSpec.requires[k]`
  // AND every callee scalar parameter `min`/`max` assumption the callee was proved under!
  const vcs: SmtVc[] = [vcEns];
  const hasCalleeScalarBounds = calleeSpec.params.some((p) => p.kind === "int" && (p.min !== null || p.max !== null));
  if (calleeSpec.requires.length > 0 || hasCalleeScalarBounds) {
    const rEntry = freshState("rc0", 0, nextSym, termBudget);
    const rCall = freshState("rc1", 0, nextSym, termBudget);
    const rParamTerms = new Map<string, string>();
    for (let i = 0; i < callerSpec.params.length; i++) {
      const p = callerSpec.params[i] as SpecParam;
      const rn = rBindings.paramBindings.get(p.name);
      if (rn === undefined) return { ok: false, code: "prove-callee-requires-unentailed", message: `caller param '${p.name}' unbound` };
      const t = readReg(rEntry.st, rn);
      if (t === null) return { ok: false, code: "prove-callee-requires-unentailed", message: `caller param '${p.name}' invalid reg` };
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
      retBindings: rBindings.retBindings,
      retExprs: new Map<string, SpecExpr>(),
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
      if (!p.nullable) hypLines.push("(assert (not (= " + pt + " " + bv64Int(0) + ")))");
      if (p.spanParam !== null) {
        const sp = rParamTerms.get(p.spanParam);
        if (sp !== undefined) hypLines.push("(assert (bvuge (bvadd " + pt + " " + sp + ") " + pt + "))");
      } else if (p.fixedSpan !== null) {
        hypLines.push("(assert (bvuge (bvadd " + pt + " " + bv64Int(p.fixedSpan) + ") " + pt + "))");
      }
    }
    for (let i = 0; i < callerSpec.requires.length; i++) {
      const rq = lowerExpr(callerSpec.requires[i] as SpecExpr, rCtxPre);
      if (rq === null) return { ok: false, code: "prove-callee-requires-unentailed", message: "cannot lower caller requires" };
      hypLines.push("(assert " + rq + ")");
    }
    for (let i = 0; i < callSiteRequires.length; i++) {
      const rq = lowerExpr(callSiteRequires[i] as SpecExpr, rCtxCall);
      if (rq === null) return { ok: false, code: "prove-callee-requires-unentailed", message: "cannot lower callSite requires" };
      hypLines.push("(assert " + rq + ")");
    }
    // Lower callee's requires and scalar param min/max bounds with callee's entry state = rCall (the state at the call site)!
    const cAtCallParamTerms = new Map<string, string>();
    for (let i = 0; i < calleeSpec.params.length; i++) {
      const p = calleeSpec.params[i] as SpecParam;
      const rn = cBindings.paramBindings.get(p.name);
      if (rn === undefined) return { ok: false, code: "prove-callee-requires-unentailed", message: `callee param '${p.name}' unbound` };
      const t = readReg(rCall.st, rn);
      if (t === null) return { ok: false, code: "prove-callee-requires-unentailed", message: `callee param '${p.name}' invalid reg` };
      cAtCallParamTerms.set(p.name, t);
    }
    const cAtCallCtx: LowerCtx = {
      spec: calleeSpec,
      entryState: rCall.st,
      curState: rCall.st,
      paramBindings: cBindings.paramBindings,
      paramTerms: cAtCallParamTerms,
      retBindings: cBindings.retBindings,
      retExprs: cRetExprs,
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
      const g = lowerExpr(calleeSpec.requires[i] as SpecExpr, cAtCallCtx);
      if (g === null) return { ok: false, code: "prove-callee-requires-unentailed", message: "cannot lower callee requires at call site" };
      reqGoals.push(g);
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
