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
import { MAX_CUTPOINTS, canonicalX64RegBase, subRegForSort, validateX64LocForSort, type HintInvariant, type ProofHints } from "./hints.ts";
import type { RoutineSpec, SpecByteSpanRef, SpecExpr, SpecFold, SpecParam, SpecResult, SpecSort, U65 } from "./types.ts";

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

type ExecLoc =
  | { kind: "at"; offset: number }
  | { kind: "returned" };

type SymState = {
  regs: Map<string, string>;
  mem: string;
  cf: string;
  zf: string;
  sf: string;
  of: string;
  loc: ExecLoc;
  path: string[];
  decls: string[];
  defs: string[];
  nextSym: { n: number };
  termBudget: { remaining: number };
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
  return {
    regs,
    mem: st.mem,
    cf: st.cf,
    zf: st.zf,
    sf: st.sf,
    of: st.of,
    loc: st.loc,
    path: st.path.slice(),
    decls: st.decls.slice(),
    defs: st.defs.slice(),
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
    st: { regs, mem, cf, zf, sf, of, loc: { kind: "at", offset: pc }, path: [], decls: [], defs: [], nextSym, termBudget },
    decls,
  };
}

function readReg(st: SymState, name: string): string | null {
  const info = lookupSubReg(name);
  if (info === null) return null;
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

type StepResult = { ok: true; next: SymState[] } | { ok: false; code: string; message: string };

function stepInsn(st: SymState, ins: DecodedInsn, codeLen: number): StepResult {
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
    return { ok: true, next: [s] };
  }
  if (op === "jmp") {
    if (ins.branchTarget === null) return { ok: false, code: "prove-unmodeled-insn", message: `indirect jmp at 0x${ins.offset.toString(16)}` };
    if (ins.branchTarget < 0 || ins.branchTarget >= codeLen) {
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
    if (ins.branchTarget < 0 || ins.branchTarget >= codeLen) {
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
    s.mem = bindMem(s, storeMem(s.mem, newRsp, v, 8));
    return { ok: true, next: [s] };
  }
  if (op === "pop") {
    if (ins.dstReg === null) return { ok: false, code: "prove-unmodeled-insn", message: `pop without dstReg at 0x${ins.offset.toString(16)}` };
    const curRsp = s.regs.get("rsp") as string;
    const val = loadMem(s.mem, curRsp, 8);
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
      if (!writeReg(s, ins.dstReg, loadMem(s.mem, addr, mem.width))) {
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
      s.mem = bindMem(s, storeMem(s.mem, bindBv(s, 64, addr), bindBv(s, mem.width * 8, sv), mem.width));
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
      sv = loadMem(s.mem, addr, mem.width);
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
      a = loadMem(s.mem, dstAddr, mem.width);
      b = ins.srcReg !== null ? readReg(s, ins.srcReg) : ins.immediate !== null ? bvLit(ins.immediate, dstWidth) : null;
    } else if (ins.dstReg !== null) {
      a = readReg(s, ins.dstReg);
      if (mem !== null) {
        const addr = calcAddr(s, mem);
        if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} src addr` };
        b = loadMem(s.mem, addr, mem.width);
      } else if (ins.srcReg !== null) {
        b = readReg(s, ins.srcReg);
      } else if (ins.immediate !== null) {
        b = bvLit(ins.immediate, w);
      }
    }
    if (a === null || b === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} operands at 0x${ins.offset.toString(16)}` };
    const r = bindBv(s, dstWidth, "(" + bvOp + " " + a + " " + b + ")");
    if (dstAddr !== null && mem !== null) {
      s.mem = bindMem(s, storeMem(s.mem, bindBv(s, 64, dstAddr), r, mem.width));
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
      a = loadMem(s.mem, addr, mem.width);
      b = ins.srcReg !== null ? readReg(s, ins.srcReg) : ins.immediate !== null ? bvLit(ins.immediate, cw) : null;
    } else if (ins.dstReg !== null) {
      a = readReg(s, ins.dstReg);
      if (mem !== null) {
        const addr = calcAddr(s, mem);
        if (addr === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} src mem` };
        b = loadMem(s.mem, addr, mem.width);
      } else if (ins.srcReg !== null) {
        b = readReg(s, ins.srcReg);
      } else if (ins.immediate !== null) {
        b = bvLit(ins.immediate, w);
      }
    }
    if (a === null || b === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op} operands` };
    if (op === "cmp") setFlagsSub(s, a, b, "(bvsub " + a + " " + b + ")", cw);
    else setFlagsLogic(s, "(bvand " + a + " " + b + ")", cw);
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
      if (addr !== null) srcVal = loadMem(s.mem, addr, mem.width);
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
        if (addr !== null) lhsRaw = loadMem(s.mem, bindBv(s, 64, addr), mem.width);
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
        if (addr !== null) rhsRaw = loadMem(s.mem, bindBv(s, 64, addr), mem.width);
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

  return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled x86-64 instruction '${op}' at offset 0x${ins.offset.toString(16)}` };
}

type LowerCtx = {
  spec: RoutineSpec;
  entryState: SymState;
  curState: SymState;
  paramBindings: Map<string, string>;
  retBindings: Map<string, string>;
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
      const regName = ctx.paramBindings.get(expr.name);
      if (regName === undefined) return null;
      const t = readReg(ctx.entryState, regName);
      return t === null ? null : { term: t, safe: "true" };
    }
    case "result": {
      const loc = ctx.retBindings.get(expr.name);
      if (loc === undefined) return null;
      if (loc === "cf") return { term: ctx.curState.cf, safe: "true" };
      if (loc === "zf") return { term: ctx.curState.zf, safe: "true" };
      if (loc === "sf") return { term: ctx.curState.sf, safe: "true" };
      if (loc === "of") return { term: ctx.curState.of, safe: "true" };
      const t = readReg(ctx.curState, loc);
      return t === null ? null : { term: t, safe: "true" };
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
      const baseReg = ctx.paramBindings.get(expr.ptr);
      if (baseReg === undefined) return null;
      const base = readReg(ctx.entryState, baseReg);
      const off = lowerExprChecked(expr.off, ctx);
      if (base === null || off === null) return null;
      const mem = expr.mem === "pre" ? ctx.entryState.mem : ctx.curState.mem;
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
        return { term: "(= " + ctx.curState.mem + " " + ctx.entryState.mem + ")", safe: "true" };
      }
      const rsp0 = ctx.entryState.regs.get("rsp") as string;
      const lo = "(bvsub " + rsp0 + " " + bv64Int(privBytes) + ")";
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> (or (bvult " + fa + " " + lo + ") (bvuge " + fa + " " + rsp0 + ")) (= (select " + ctx.curState.mem + " " + fa + ") (select " + ctx.entryState.mem + " " + fa + "))))",
        safe: "true",
      };
    }
    case "frame_outside": {
      const baseReg = ctx.paramBindings.get(expr.ptr);
      if (baseReg === undefined) return null;
      const base = readReg(ctx.entryState, baseReg);
      const off = lowerExprChecked(expr.off, ctx);
      const len = lowerExprChecked(expr.len, ctx);
      if (base === null || off === null || len === null) return null;
      const wLo = "(bvadd " + base + " " + off.term + ")";
      const wHi = "(bvadd " + wLo + " " + len.term + ")";
      const fa = "fa_" + String(ctx.nextQuantId.n);
      ctx.nextQuantId.n += 1;
      return {
        term: "(forall ((" + fa + " (_ BitVec 64))) (=> (or (bvult " + fa + " " + wLo + ") (bvuge " + fa + " " + wHi + ")) (= (select " + ctx.curState.mem + " " + fa + ") (select " + ctx.entryState.mem + " " + fa + "))))",
        safe: andSafe([off.safe, len.safe]),
      };
    }
    case "reg": {
      if (!validateX64LocForSort(expr.name, expr.sort, false).ok) return null;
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

    if (p.abiReg !== undefined) {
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

  const retBindings = new Map<string, string>();
  const usedRetLocs = new Map<string, string>();
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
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

function runAcyclic(
  insnMap: Map<number, DecodedInsn>,
  codeLen: number,
  start: SymState,
  stopOffsets: Set<number>,
): { ok: true; exits: SymState[] } | { ok: false; code: string; message: string } {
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
    const stepped = stepInsn(st, ins, codeLen);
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
  return { ok: true, exits };
}

function makeVc(name: string, kind: SmtVcKind, lines: string[], qfLines?: string[]): SmtVc | null {
  const smt2 = lines.join("\n") + "\n";
  if (smt2.length > MAX_VC_CHARS) return null;
  let qfSmt2: string | undefined = undefined;
  if (qfLines !== undefined) {
    const q = qfLines.join("\n") + "\n";
    if (q.length <= MAX_VC_CHARS) qfSmt2 = q;
  }
  return { name, kind, smt2, qfSmt2, sha256: sha256Text(smt2) };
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

export function emitX64ProofVcs(
  bytes: readonly number[],
  spec: RoutineSpec,
  hints: ProofHints | null,
  eraseOnly: boolean = false,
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

  const decoded = decodeLeaf(bytes);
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

  const bindings = buildBindings(spec, hints);
  if (!bindings.ok) return bindings;
  const { paramBindings, retBindings } = bindings;
  const nextSym = { n: 0 };
  const termBudget = { remaining: MAX_TERM_CHARS };
  const entry = freshState("s0", 0, nextSym, termBudget);
  const foldFnNames = new Map<string, string>();
  const baseHeader: string[] = [
    "(set-option :produce-models false)",
    ...entry.decls,
  ];
  const preAsserts: string[] = [];

  // Contract bounds + pointer non-wrap + disjoint_pairs
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const regName = paramBindings.get(p.name);
    if (regName === undefined) return { ok: false, code: "prove-binding-error", message: `no register binding for '${p.name}'` };
    const pTerm = readReg(entry.st, regName);
    if (pTerm === null) return { ok: false, code: "prove-binding-error", message: `invalid register '${regName}'` };
    if (p.kind === "int") {
      if (p.min !== null) preAsserts.push("(bvuge " + pTerm + " " + u65ToSmt(p.min, p.sort) + ")");
      if (p.max !== null) preAsserts.push("(bvule " + pTerm + " " + u65ToSmt(p.max, p.sort) + ")");
    } else {
      if (!p.nullable) preAsserts.push("(not (= " + pTerm + " " + bv64Int(0) + "))");
      if (p.spanParam !== null) {
        const spReg = paramBindings.get(p.spanParam);
        const spTerm = spReg !== undefined ? readReg(entry.st, spReg) : null;
        if (spTerm !== null) {
          preAsserts.push("(bvuge (bvadd " + pTerm + " " + spTerm + ") " + pTerm + ")");
        }
      } else if (p.fixedSpan !== null) {
        preAsserts.push("(bvuge (bvadd " + pTerm + " " + bv64Int(p.fixedSpan) + ") " + pTerm + ")");
      }
    }
  }
  const privBytes = spec.stackBytes + spec.redZoneBytes;
  if (privBytes > 0) {
    preAsserts.push("(bvuge s0_rsp " + bv64Int(privBytes + 16) + ")");
    const privLo = "(bvsub s0_rsp " + bv64Int(privBytes) + ")";
    for (let i = 0; i < spec.params.length; i++) {
      const p = spec.params[i] as SpecParam;
      if (p.kind !== "ptr") continue;
      const regName = paramBindings.get(p.name);
      if (regName === undefined) continue;
      const pTerm = readReg(entry.st, regName);
      if (pTerm === null) continue;
      let spanTerm: string | null = null;
      if (p.spanParam !== null) {
        const spReg = paramBindings.get(p.spanParam);
        if (spReg !== undefined) spanTerm = readReg(entry.st, spReg);
      } else if (p.fixedSpan !== null) {
        spanTerm = bv64Int(p.fixedSpan);
      }
      if (spanTerm !== null) {
        preAsserts.push("(or (bvule (bvadd " + pTerm + " " + spanTerm + ") " + privLo + ") (bvuge " + pTerm + " s0_rsp))");
      }
    }
  }

  // Declare guarded fold functions + axioms (`n < count`, `count < 2^64 - 1`)
  const nextQuantId = { n: 0 };
  const ctxBase: LowerCtx = {
    spec,
    entryState: entry.st,
    curState: entry.st,
    paramBindings,
    retBindings,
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
    foldInfos.push({ fnName, stepIdx, baseAssert, stepBody });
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

  const vcs: SmtVc[] = [];
  let totalSmtChars = 0;
  function pushVc(name: string, kind: SmtVcKind, lines: string[], qfLines?: string[]): { ok: true } | { ok: false; code: string; message: string } {
    const vc = makeVc(name, kind, lines, qfLines);
    if (vc === null || totalSmtChars + vc.smt2.length > MAX_TOTAL_SMT_CHARS) {
      return { ok: false, code: "prove-term-budget", message: `SMT-LIB2 output exceeded size budget on VC '${name}'` };
    }
    totalSmtChars += vc.smt2.length;
    vcs.push(vc);
    return { ok: true };
  }

  // VC 0: Non-vacuity check (MUST be `sat`; never constrains fold counts to a fixed value)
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

  // Entry VCs: 0 -> {cutpoints, ret}
  const entryRun = runAcyclic(insnMap, bytes.length, entry.st, stopOffsets);
  if (!entryRun.ok) return entryRun;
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
    const lines: string[] = [...baseHeader, ...ex.decls];
    for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
    for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
    for (let k = 0; k < ex.defs.length; k++) lines.push("(assert " + (ex.defs[k] as string) + ")");
    for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
    lines.push("(assert (not " + goal + "))");
    lines.push("(check-sat)");
    const qfLines = buildFoldQfWeakeningLines([...baseHeader, ...ex.decls], preAsserts, foldInfos, null, ex.defs, ex.path, goal);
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
    };
    const cutRuns: CutRun[] = [];
    const cutNodes: number[] = [];
    const adj = new Map<number, Set<number>>();

    for (let h = 0; h < hints.invariants.length; h++) {
      const inv = hints.invariants[h] as HintInvariant;
      const lp = freshState("sl_" + inv.offset.toString(16), inv.offset, nextSym, termBudget);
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
      const lpRun = runAcyclic(insnMap, bytes.length, lp.st, stopOffsets);
      if (!lpRun.ok) return lpRun;
      const targets = new Set<number>();
      for (let i = 0; i < lpRun.exits.length; i++) {
        const ex = lpRun.exits[i] as SymState;
        if (ex.loc.kind === "at") targets.add(ex.loc.offset);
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
        for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
        lines.push("(assert (not " + goal + "))");
        lines.push("(check-sat)");
        const qfLines = buildFoldQfWeakeningLines([...baseHeader, ...cr.lpDecls, ...ex.decls], preAsserts, foldInfos, cr.preInv, ex.defs, ex.path, goal);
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
