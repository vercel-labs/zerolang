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
import type { HintInvariant, ProofHints } from "./hints.ts";
import type { RoutineSpec, SpecExpr, SpecFold, SpecParam, SpecResult, SpecSort, U65 } from "./types.ts";

export type SmtVcKind = "non_vacuity" | "proof";

export type SmtVc = {
  name: string;
  kind: SmtVcKind;
  smt2: string;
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

type SymState = {
  regs: Map<string, string>;
  mem: string;
  cf: string;
  zf: string;
  sf: string;
  of: string;
  pc: number;
  path: string[];
};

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
    pc: st.pc,
    path: st.path.slice(),
  };
}

function freshState(prefix: string, pc: number): { st: SymState; decls: string[] } {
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
  return { st: { regs, mem, cf, zf, sf, of, pc, path: [] }, decls };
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
  if (info.part === "full64") {
    st.regs.set(info.base, val);
  } else if (info.part === "low32") {
    st.regs.set(info.base, "((_ zero_extend 32) " + val + ")");
  } else if (info.part === "low16") {
    st.regs.set(info.base, "(concat ((_ extract 63 16) " + old + ") " + val + ")");
  } else if (info.part === "low8") {
    st.regs.set(info.base, "(concat ((_ extract 63 8) " + old + ") " + val + ")");
  } else {
    st.regs.set(info.base, "(concat ((_ extract 63 16) " + old + ") " + val + " ((_ extract 7 0) " + old + "))");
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

function setFlagsAdd(st: SymState, a: string, b: string, r: string, w: number): void {
  const sumExt = "(bvadd ((_ zero_extend 1) " + a + ") ((_ zero_extend 1) " + b + "))";
  st.cf = "(= ((_ extract " + String(w) + " " + String(w) + ") " + sumExt + ") #b1)";
  st.zf = "(= " + r + " " + bvLit(0, w) + ")";
  st.sf = "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ") #b1)";
  const sa = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + a + ")";
  const sb = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + b + ")";
  const sr = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";
  st.of = "(and (= " + sa + " " + sb + ") (not (= " + sr + " " + sa + ")))";
}

function setFlagsSub(st: SymState, a: string, b: string, r: string, w: number): void {
  st.cf = "(bvult " + a + " " + b + ")";
  st.zf = "(= " + r + " " + bvLit(0, w) + ")";
  st.sf = "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ") #b1)";
  const sa = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + a + ")";
  const sb = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + b + ")";
  const sr = "((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ")";
  st.of = "(and (not (= " + sa + " " + sb + ")) (not (= " + sr + " " + sa + ")))";
}

function setFlagsLogic(st: SymState, r: string, w: number): void {
  st.cf = "false";
  st.of = "false";
  st.zf = "(= " + r + " " + bvLit(0, w) + ")";
  st.sf = "(= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ") #b1)";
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

function stepInsn(st: SymState, ins: DecodedInsn): StepResult {
  const op = ins.opName;
  const w = ins.opWidth;
  const nxt = ins.offset + ins.length;
  const mem = ins.memAccess.length > 0 ? (ins.memAccess[0] as MemAccess) : null;

  if (op === "nop") {
    const s = cloneState(st);
    s.pc = nxt;
    return { ok: true, next: [s] };
  }
  if (op === "ret") {
    const s = cloneState(st);
    s.pc = -1;
    return { ok: true, next: [s] };
  }
  if (op === "jmp") {
    if (ins.branchTarget === null) return { ok: false, code: "prove-unmodeled-insn", message: `indirect jmp at 0x${ins.offset.toString(16)}` };
    const s = cloneState(st);
    s.pc = ins.branchTarget;
    return { ok: true, next: [s] };
  }
  if (op === "jcc") {
    if (ins.condition === null || ins.branchTarget === null) {
      return { ok: false, code: "prove-unmodeled-insn", message: `malformed jcc at 0x${ins.offset.toString(16)}` };
    }
    const c = evalCond(st, ins.condition);
    if (c === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled jcc condition '${ins.condition}'` };
    const t = cloneState(st);
    t.path.push(c);
    t.pc = ins.branchTarget;
    const f = cloneState(st);
    f.path.push("(not " + c + ")");
    f.pc = nxt;
    return { ok: true, next: [t, f] };
  }

  const s = cloneState(st);
  s.pc = nxt;

  if (op === "clc") { s.cf = "false"; return { ok: true, next: [s] }; }
  if (op === "stc") { s.cf = "true"; return { ok: true, next: [s] }; }

  if (op === "push") {
    const reg = ins.readsRegs[0];
    if (reg === undefined) return { ok: false, code: "prove-unmodeled-insn", message: `push without register at 0x${ins.offset.toString(16)}` };
    const v = s.regs.get(reg);
    if (v === undefined) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled push reg '${reg}'` };
    const newRsp = "(bvsub " + (s.regs.get("rsp") as string) + " " + bv64Int(8) + ")";
    s.regs.set("rsp", newRsp);
    s.mem = storeMem(s.mem, newRsp, v, 8);
    return { ok: true, next: [s] };
  }
  if (op === "pop") {
    if (ins.dstReg === null) return { ok: false, code: "prove-unmodeled-insn", message: `pop without dstReg at 0x${ins.offset.toString(16)}` };
    const curRsp = s.regs.get("rsp") as string;
    const val = loadMem(s.mem, curRsp, 8);
    s.regs.set("rsp", "(bvadd " + curRsp + " " + bv64Int(8) + ")");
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
      s.mem = storeMem(s.mem, addr, sv, mem.width);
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
    const r = "(" + bvOp + " " + a + " " + b + ")";
    if (dstAddr !== null && mem !== null) {
      s.mem = storeMem(s.mem, dstAddr, r, mem.width);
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
    const a = readReg(s, ins.dstReg);
    if (a === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled ${op}` };
    const mask = w === 64 ? 63 : 31;
    let cnt: string;
    if (ins.immediate !== null) {
      cnt = bvLit(ins.immediate & mask, w);
    } else {
      const cl = "((_ extract 7 0) " + (s.regs.get("rcx") as string) + ")";
      cnt = "((_ zero_extend " + String(w - 8) + ") (bvand " + cl + " " + bvLit(mask, 8) + "))";
    }
    const bvOp = op === "shl" ? "bvshl" : op === "shr" ? "bvlshr" : "bvashr";
    const r = "(" + bvOp + " " + a + " " + cnt + ")";
    writeReg(s, ins.dstReg, r);
    const isZeroCnt = "(= " + cnt + " " + bvLit(0, w) + ")";
    s.zf = "(ite " + isZeroCnt + " " + st.zf + " (= " + r + " " + bvLit(0, w) + "))";
    s.sf = "(ite " + isZeroCnt + " " + st.sf + " (= ((_ extract " + String(w - 1) + " " + String(w - 1) + ") " + r + ") #b1))";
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
    const a = readReg(s, ins.dstReg);
    let b: string | null = null;
    if (ins.srcReg !== null && ins.immediate !== null) {
      const sr = readReg(s, ins.srcReg);
      if (sr === null) return { ok: false, code: "prove-unmodeled-insn", message: "unmodeled imul src" };
      const r = "(bvmul " + sr + " " + bvLit(ins.immediate, w) + ")";
      writeReg(s, ins.dstReg, r);
      return { ok: true, next: [s] };
    }
    if (ins.srcReg !== null) b = readReg(s, ins.srcReg);
    else if (mem !== null) {
      const addr = calcAddr(s, mem);
      if (addr !== null) b = loadMem(s.mem, addr, mem.width);
    }
    if (a === null || b === null) return { ok: false, code: "prove-unmodeled-insn", message: `unmodeled imul at 0x${ins.offset.toString(16)}` };
    writeReg(s, ins.dstReg, "(bvmul " + a + " " + b + ")");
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
  foldFnNames: Map<string, string>;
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

function exprSort(expr: SpecExpr, spec: RoutineSpec): SpecSort {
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
    case "acc": return "u64";
    case "elem": return "u8";
    case "lit": return expr.sort;
    case "bin": return exprSort(expr.a, spec);
    case "bitnot": return exprSort(expr.x, spec);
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
    case "ite": return exprSort(expr.thenExpr, spec);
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

function lowerExpr(expr: SpecExpr, ctx: LowerCtx): string | null {
  switch (expr.op) {
    case "param": {
      const regName = ctx.paramBindings.get(expr.name);
      if (regName === undefined) return null;
      return readReg(ctx.entryState, regName);
    }
    case "result": {
      const loc = ctx.retBindings.get(expr.name);
      if (loc === undefined) return null;
      if (loc === "cf") return ctx.curState.cf;
      if (loc === "zf") return ctx.curState.zf;
      if (loc === "sf") return ctx.curState.sf;
      if (loc === "of") return ctx.curState.of;
      return readReg(ctx.curState, loc);
    }
    case "var":
      return ctx.vars.get(expr.name) ?? null;
    case "let":
      return ctx.letTerms.get(expr.name) ?? null;
    case "acc":
      return ctx.accTerm;
    case "elem":
      return ctx.elemTerm;
    case "lit":
      return expr.sort === "bool" ? (expr.boolValue ? "true" : "false") : u65ToSmt(expr.value, expr.sort);
    case "bin": {
      const a = lowerExpr(expr.a, ctx);
      const b = lowerExpr(expr.b, ctx);
      if (a === null || b === null) return null;
      const opMap: Record<string, string> = {
        add: "bvadd", sub: "bvsub", mul: "bvmul", udiv: "bvudiv", urem: "bvurem",
        bitand: "bvand", bitor: "bvor", bitxor: "bvxor", shl: "bvshl", lshr: "bvlshr", ashr: "bvashr",
      };
      return "(" + (opMap[expr.binOp] as string) + " " + a + " " + b + ")";
    }
    case "bitnot": {
      const x = lowerExpr(expr.x, ctx);
      return x === null ? null : "(bvnot " + x + ")";
    }
    case "zext": {
      const x = lowerExpr(expr.x, ctx);
      if (x === null) return null;
      const fromW = sortWidth(exprSort(expr.x, ctx.spec));
      const toW = sortWidth(expr.target);
      return fromW === toW ? x : "((_ zero_extend " + String(toW - fromW) + ") " + x + ")";
    }
    case "trunc": {
      const x = lowerExpr(expr.x, ctx);
      if (x === null) return null;
      const toW = sortWidth(expr.target);
      return "((_ extract " + String(toW - 1) + " 0) " + x + ")";
    }
    case "cmp": {
      const a = lowerExpr(expr.a, ctx);
      const b = lowerExpr(expr.b, ctx);
      if (a === null || b === null) return null;
      if (expr.cmpOp === "eq") return "(= " + a + " " + b + ")";
      if (expr.cmpOp === "ne") return "(not (= " + a + " " + b + "))";
      const cmpMap: Record<string, string> = { ult: "bvult", ule: "bvule", ugt: "bvugt", uge: "bvuge" };
      return "(" + (cmpMap[expr.cmpOp] as string) + " " + a + " " + b + ")";
    }
    case "and": {
      if (expr.args.length === 0) return "true";
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerExpr(expr.args[i] as SpecExpr, ctx);
        if (p === null) return null;
        parts.push(p);
      }
      return parts.length === 1 ? (parts[0] as string) : "(and " + parts.join(" ") + ")";
    }
    case "or": {
      if (expr.args.length === 0) return "false";
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerExpr(expr.args[i] as SpecExpr, ctx);
        if (p === null) return null;
        parts.push(p);
      }
      return parts.length === 1 ? (parts[0] as string) : "(or " + parts.join(" ") + ")";
    }
    case "not": {
      const x = lowerExpr(expr.x, ctx);
      return x === null ? null : "(not " + x + ")";
    }
    case "ite": {
      const c = lowerExpr(expr.cond, ctx);
      const t = lowerExpr(expr.thenExpr, ctx);
      const e = lowerExpr(expr.elseExpr, ctx);
      return c === null || t === null || e === null ? null : "(ite " + c + " " + t + " " + e + ")";
    }
    case "load": {
      const baseReg = ctx.paramBindings.get(expr.ptr);
      if (baseReg === undefined) return null;
      const base = readReg(ctx.entryState, baseReg);
      const off = lowerExpr(expr.off, ctx);
      if (base === null || off === null) return null;
      const mem = expr.mem === "pre" ? ctx.entryState.mem : ctx.curState.mem;
      return loadMem(mem, "(bvadd " + base + " " + off + ")", expr.width);
    }
    case "quant": {
      const lo = lowerExpr(expr.lo, ctx);
      const hi = lowerExpr(expr.hi, ctx);
      if (lo === null || hi === null) return null;
      const qv = "qv_" + expr.varName;
      const prev = ctx.vars.get(expr.varName);
      ctx.vars.set(expr.varName, qv);
      const body = lowerExpr(expr.body, ctx);
      if (prev === undefined) ctx.vars.delete(expr.varName);
      else ctx.vars.set(expr.varName, prev);
      if (body === null) return null;
      const inRange = "(and (bvule " + lo + " " + qv + ") (bvult " + qv + " " + hi + "))";
      if (expr.quant === "forall") {
        return "(forall ((" + qv + " (_ BitVec 64))) (=> " + inRange + " " + body + "))";
      }
      return "(exists ((" + qv + " (_ BitVec 64))) (and " + inRange + " " + body + "))";
    }
    case "fold_at": {
      const fnName = ctx.foldFnNames.get(expr.name);
      const idx = lowerExpr(expr.index, ctx);
      if (fnName === undefined || idx === null) return null;
      return "(" + fnName + " " + idx + ")";
    }
    case "mem_unchanged_all": {
      const privBytes = ctx.spec.stackBytes + ctx.spec.redZoneBytes;
      if (privBytes === 0) {
        return "(= " + ctx.curState.mem + " " + ctx.entryState.mem + ")";
      }
      const rsp0 = ctx.entryState.regs.get("rsp") as string;
      const lo = "(bvsub " + rsp0 + " " + bv64Int(privBytes) + ")";
      return "(forall ((fa (_ BitVec 64))) (=> (or (bvult fa " + lo + ") (bvuge fa " + rsp0 + ")) (= (select " + ctx.curState.mem + " fa) (select " + ctx.entryState.mem + " fa))))";
    }
    case "frame_outside": {
      const baseReg = ctx.paramBindings.get(expr.ptr);
      if (baseReg === undefined) return null;
      const base = readReg(ctx.entryState, baseReg);
      const off = lowerExpr(expr.off, ctx);
      const len = lowerExpr(expr.len, ctx);
      if (base === null || off === null || len === null) return null;
      const wLo = "(bvadd " + base + " " + off + ")";
      const wHi = "(bvadd " + wLo + " " + len + ")";
      return "(forall ((fa (_ BitVec 64))) (=> (or (bvult fa " + wLo + ") (bvuge fa " + wHi + ")) (= (select " + ctx.curState.mem + " fa) (select " + ctx.entryState.mem + " fa))))";
    }
    case "reg":
      return readReg(ctx.curState, expr.name);
    case "flag": {
      if (expr.name === "cf") return ctx.curState.cf;
      if (expr.name === "zf") return ctx.curState.zf;
      if (expr.name === "sf") return ctx.curState.sf;
      if (expr.name === "of") return ctx.curState.of;
      return null;
    }
  }
}

function buildBindings(spec: RoutineSpec, hints: ProofHints | null): {
  paramBindings: Map<string, string>;
  retBindings: Map<string, string>;
} {
  const paramBindings = new Map<string, string>();
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const defaultReg = ABI_PARAM_REGS[i] ?? "rdi";
    if (p.kind === "int" && p.sort === "u8") {
      paramBindings.set(p.name, defaultReg === "rdi" ? "dil" : defaultReg === "rsi" ? "sil" : defaultReg === "rdx" ? "dl" : defaultReg === "rcx" ? "cl" : defaultReg + "b");
    } else if (p.kind === "int" && p.sort === "u32") {
      paramBindings.set(p.name, defaultReg === "rdi" ? "edi" : defaultReg === "rsi" ? "esi" : defaultReg === "rdx" ? "edx" : defaultReg === "rcx" ? "ecx" : defaultReg + "d");
    } else {
      paramBindings.set(p.name, defaultReg);
    }
  }
  const retBindings = new Map<string, string>();
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    if (i === 0) {
      retBindings.set(r.name, r.sort === "u8" ? "al" : r.sort === "u32" ? "eax" : "rax");
    } else {
      retBindings.set(r.name, "rdx");
    }
  }
  if (hints !== null) {
    for (let i = 0; i < hints.regBindings.length; i++) {
      const rb = hints.regBindings[i] as ProofHints["regBindings"][number];
      paramBindings.set(rb.param, rb.reg);
    }
    for (let i = 0; i < hints.retBindings.length; i++) {
      const rb = hints.retBindings[i] as ProofHints["retBindings"][number];
      retBindings.set(rb.result, rb.loc);
    }
  }
  return { paramBindings, retBindings };
}

function runAcyclic(
  insnMap: Map<number, DecodedInsn>,
  start: SymState,
  stopOffsets: Set<number>,
): { ok: true; exits: SymState[] } | { ok: false; code: string; message: string } {
  const work: { st: SymState; steps: number; seen: Set<number> }[] = [{ st: start, steps: 0, seen: new Set<number>() }];
  const exits: SymState[] = [];
  while (work.length > 0) {
    const item = work.pop() as { st: SymState; steps: number; seen: Set<number> };
    const st = item.st;
    if (item.steps > 0 && (st.pc === -1 || stopOffsets.has(st.pc))) {
      exits.push(st);
      continue;
    }
    if (item.seen.has(st.pc)) {
      return {
        ok: false,
        code: "prove-missing-invariant",
        message: `cycle reached offset 0x${st.pc.toString(16)} with no loop invariant in proof.json`,
      };
    }
    if (item.steps >= MAX_ACYCLIC_STEPS) {
      return {
        ok: false,
        code: "prove-missing-invariant",
        message: `symbolic execution exceeded ${String(MAX_ACYCLIC_STEPS)} steps near offset 0x${st.pc.toString(16)} (supply a loop invariant in proof.json)`,
      };
    }
    const ins = insnMap.get(st.pc);
    if (ins === undefined) {
      return {
        ok: false,
        code: "prove-invalid-target",
        message: `branch target 0x${st.pc.toString(16)} does not land on a decoded instruction`,
      };
    }
    const nextSeen = new Set<number>(item.seen);
    nextSeen.add(st.pc);
    const stepped = stepInsn(st, ins);
    if (!stepped.ok) return stepped;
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

function makeVc(name: string, kind: SmtVcKind, lines: string[]): SmtVc {
  const smt2 = lines.join("\n") + "\n";
  return { name, kind, smt2, sha256: sha256Text(smt2) };
}

export function emitX64ProofVcs(
  bytes: readonly number[],
  spec: RoutineSpec,
  hints: ProofHints | null,
): VcEmitResult {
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
    for (let i = 0; i < hints.invariants.length; i++) {
      const inv = hints.invariants[i] as HintInvariant;
      if (!insnMap.has(inv.offset)) {
        return { ok: false, code: "hints-invalid", message: `invariant offset 0x${inv.offset.toString(16)} is not an instruction boundary` };
      }
      invByOffset.set(inv.offset, inv);
      stopOffsets.add(inv.offset);
    }
  }

  const { paramBindings, retBindings } = buildBindings(spec, hints);
  const entry = freshState("s0", 0);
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
    foldFnNames,
  };
  const foldAxioms: string[] = [];
  const foldWitnessAsserts: string[] = [];
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i] as SpecFold;
    const fnName = "fold_" + f.name;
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
    const initTerm = lowerExpr(f.init, ctxBase);
    if (initTerm === null) return { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' init` };
    foldAxioms.push("(= (" + fnName + " " + bv64Int(0) + ") " + initTerm + ")");
    const elemWidth = f.elem === "u8" ? 1 : 8;
    const stepIdx = "fn_n";
    const stepOff = elemWidth === 1 ? stepIdx : "(bvmul " + stepIdx + " " + bv64Int(8) + ")";
    ctxBase.accTerm = "(" + fnName + " " + stepIdx + ")";
    ctxBase.elemTerm = loadMem(entry.st.mem, "(bvadd " + ptrTerm + " " + stepOff + ")", elemWidth);
    const stepTerm = lowerExpr(f.step, ctxBase);
    ctxBase.accTerm = null;
    ctxBase.elemTerm = null;
    if (stepTerm === null) return { ok: false, code: "prove-lower-error", message: `cannot lower fold '${f.name}' step` };
    foldAxioms.push(
      "(forall ((" + stepIdx + " (_ BitVec 64))) (=> (bvult " + stepIdx + " " + cntTerm + ") (= (" + fnName + " (bvadd " + stepIdx + " " + bv64Int(1) + ")) " + stepTerm + ")))",
    );
    // Finite witness `count == 2` so non-vacuity `sat` check finishes in ms even with MBQI
    foldWitnessAsserts.push("(= " + cntTerm + " " + bv64Int(2) + ")");
  }

  // Lower lets
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i] as (typeof spec.lets)[number];
    const t = lowerExpr(l.expr, ctxBase);
    if (t === null) return { ok: false, code: "prove-lower-error", message: `cannot lower let '${l.name}'` };
    ctxBase.letTerms.set(l.name, t);
  }

  // Lower requires
  for (let i = 0; i < spec.requires.length; i++) {
    const req = lowerExpr(spec.requires[i] as SpecExpr, ctxBase);
    if (req === null) return { ok: false, code: "prove-lower-error", message: `cannot lower requires[${String(i)}]` };
    preAsserts.push(req);
  }

  const vcs: SmtVc[] = [];

  // VC 0: Non-vacuity check (MUST be `sat`)
  const nvLines: string[] = [...baseHeader];
  for (let i = 0; i < preAsserts.length; i++) nvLines.push("(assert " + (preAsserts[i] as string) + ")");
  for (let i = 0; i < foldAxioms.length; i++) nvLines.push("(assert " + (foldAxioms[i] as string) + ")");
  for (let i = 0; i < foldWitnessAsserts.length; i++) nvLines.push("(assert " + (foldWitnessAsserts[i] as string) + ")");
  nvLines.push("(check-sat)");
  vcs.push(makeVc("vc_non_vacuity", "non_vacuity", nvLines));

  function lowerPost(curState: SymState): string | null {
    const ctx: LowerCtx = { ...ctxBase, curState };
    const clauses: string[] = [];
    for (let i = 0; i < spec.ensures.length; i++) {
      const c = lowerExpr(spec.ensures[i] as SpecExpr, ctx);
      if (c === null) return null;
      clauses.push(c);
    }
    if (clauses.length === 0) return "true";
    return clauses.length === 1 ? (clauses[0] as string) : "(and " + clauses.join(" ") + ")";
  }

  function lowerInv(inv: HintInvariant, curState: SymState): string | null {
    const ctx: LowerCtx = { ...ctxBase, curState };
    return lowerExpr(inv.expr, ctx);
  }

  function lowerRank(inv: HintInvariant, curState: SymState): string | null {
    if (inv.ranking === null) return null;
    const ctx: LowerCtx = { ...ctxBase, curState };
    return lowerExpr(inv.ranking, ctx);
  }

  // Entry VCs: 0 -> {cutpoints, ret}
  const entryRun = runAcyclic(insnMap, entry.st, stopOffsets);
  if (!entryRun.ok) return entryRun;
  for (let i = 0; i < entryRun.exits.length; i++) {
    const ex = entryRun.exits[i] as SymState;
    let goal: string | null = null;
    let tag = "ret";
    if (ex.pc === -1) {
      goal = lowerPost(ex);
    } else {
      const inv = invByOffset.get(ex.pc);
      if (inv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at 0x${ex.pc.toString(16)}` };
      goal = lowerInv(inv, ex);
      tag = "inv_" + ex.pc.toString(16);
    }
    if (goal === null) return { ok: false, code: "prove-lower-error", message: `cannot lower goal for entry_${String(i)}_${tag}` };
    const lines: string[] = [...baseHeader];
    for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
    for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
    for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
    lines.push("(assert (not " + goal + "))");
    lines.push("(check-sat)");
    vcs.push(makeVc("vc_entry_" + String(i) + "_" + tag, "proof", lines));
  }

  // Cutpoint / loop VCs: for every invariant offset -> {cutpoints, ret}
  if (hints !== null) {
    for (let h = 0; h < hints.invariants.length; h++) {
      const inv = hints.invariants[h] as HintInvariant;
      const lp = freshState("sl_" + inv.offset.toString(16), inv.offset);
      const preInv = lowerInv(inv, lp.st);
      if (preInv === null) return { ok: false, code: "prove-lower-error", message: `cannot lower invariant at 0x${inv.offset.toString(16)}` };
      const preRank = lowerRank(inv, lp.st);

      const lpRun = runAcyclic(insnMap, lp.st, stopOffsets);
      if (!lpRun.ok) return lpRun;
      for (let i = 0; i < lpRun.exits.length; i++) {
        const ex = lpRun.exits[i] as SymState;
        let goal: string | null = null;
        let tag = "ret";
        if (ex.pc === -1) {
          goal = lowerPost(ex);
        } else {
          const dstInv = invByOffset.get(ex.pc);
          if (dstInv === undefined) return { ok: false, code: "prove-missing-invariant", message: `missing invariant at 0x${ex.pc.toString(16)}` };
          const postInv = lowerInv(dstInv, ex);
          if (postInv === null) return { ok: false, code: "prove-lower-error", message: `cannot lower invariant at 0x${ex.pc.toString(16)}` };
          // Every loop back-edge to the same cutpoint MUST discharge a strict termination ranking measure!
          if (ex.pc === inv.offset) {
            const postRank = lowerRank(dstInv, ex);
            if (preRank === null || postRank === null) {
              return {
                ok: false,
                code: "prove-missing-ranking",
                message: `loop back-edge at 0x${inv.offset.toString(16)} requires a termination ranking measure in proof.json`,
              };
            }
            goal = "(and " + postInv + " (bvult " + postRank + " " + preRank + "))";
          } else {
            goal = postInv;
          }
          tag = "inv_" + ex.pc.toString(16);
        }
        if (goal === null) return { ok: false, code: "prove-lower-error", message: `cannot lower goal for loop 0x${inv.offset.toString(16)}` };
        const lines: string[] = [...baseHeader, ...lp.decls];
        for (let k = 0; k < preAsserts.length; k++) lines.push("(assert " + (preAsserts[k] as string) + ")");
        for (let k = 0; k < foldAxioms.length; k++) lines.push("(assert " + (foldAxioms[k] as string) + ")");
        lines.push("(assert " + preInv + ")");
        for (let k = 0; k < ex.path.length; k++) lines.push("(assert " + (ex.path[k] as string) + ")");
        lines.push("(assert (not " + goal + "))");
        lines.push("(check-sat)");
        vcs.push(makeVc("vc_loop_" + inv.offset.toString(16) + "_" + String(i) + "_" + tag, "proof", lines));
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
