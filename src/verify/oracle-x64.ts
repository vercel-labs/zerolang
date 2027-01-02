/**
 * The second decoder: the verifier's cross-check, in process.
 *
 * `decode-x64.ts` produces structured facts from bytes. This module reads the same
 * bytes a different way: it walks a table of opcode forms, renders each instruction
 * as a mnemonic and Intel-syntax operand text, and reports boundaries and lengths.
 * The verifier accepts a leaf only when the two decoders agree on every instruction
 * start, length, opcode class, and the registers an instruction names.
 *
 * The two decoders share no decode logic and no operand rendering, so a bug in one
 * has to be repeated in the other to pass. Registers are spelled the way the profile
 * spells them, including byte halves, because `al` and `ah` are different storage.
 *
 * Anything this decoder does not recognize is a failure. It never guesses a length
 * and never returns a partial decode.
 */
import { X86_64_ARCH } from "../arch/descriptor.ts";
import type { OracleDecodeFailure, OracleDecodeResult, OracleInsn } from "../arch/insn.ts";
import { sliceHex } from "./bytes.ts";

export type { OracleDecodeFailure, OracleDecodeResult, OracleInsn };

type InsnOrFailure = { ok: true; insn: OracleInsn } | OracleDecodeFailure;
type EffOrFailure = { ok: true; value: Effective } | OracleDecodeFailure;

export const ORACLE_NAME = X86_64_ARCH.oracleName;

const R8_REX: readonly string[] = [
  "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
  "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];
const R8_LEGACY: readonly string[] = [
  "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
  "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];
const R16: readonly string[] = [
  "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
  "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
];
const R32: readonly string[] = [
  "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
  "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
];
const R64: readonly string[] = [
  "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];
const RXMM: readonly string[] = [
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
  "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
  "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23",
  "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31",
];

/** A register name for an index and a size in bytes; sizes above 8 fall back to 64. */
function nameOf(index: number, size: number, rex: boolean): string {
  if (size === 1) {
    return (rex ? R8_REX : R8_LEGACY)[index] as string;
  }
  if (size === 2) {
    return R16[index] as string;
  }
  if (size === 4) {
    return R32[index] as string;
  }
  return R64[index] as string;
}

function sizeText(size: number): string {
  if (size === 1) return "byte ptr ";
  if (size === 2) return "word ptr ";
  if (size === 4) return "dword ptr ";
  if (size === 16) return "xmmword ptr ";
  return "qword ptr ";
}

function hexNum(value: number): string {
  return value < 0 ? "-0x" + (-value).toString(16) : "0x" + value.toString(16);
}

type Cursor = { bytes: readonly number[]; pos: number };

function need(cur: Cursor, count: number): boolean {
  return cur.pos + count <= cur.bytes.length;
}

function little(cur: Cursor, count: number, signed: boolean): number | null {
  if (!need(cur, count)) {
    return null;
  }
  let value = 0;
  for (let i = count - 1; i >= 0; i--) {
    value = value * 256 + (cur.bytes[cur.pos + i] as number);
  }
  const limit = Math.pow(2, count * 8);
  if (signed && value >= limit / 2) {
    value -= limit;
  }
  cur.pos += count;
  return value;
}

type Rex = {
  present: boolean;
  w: boolean;
  r: boolean;
  x: boolean;
  b: boolean;
  op16: boolean;
  f3: boolean;
  f2: boolean;
  lock: boolean;
  addr32?: boolean;
  csSeg?: boolean;
  segPrefix?: "fs" | "gs";
  extraOp16?: boolean;
  notrack?: boolean;
};

/** One register-or-memory operand: its text, the register it names, and its size. */
type Effective = {
  text: string;
  reg: string | null;
  size: number;
};

type Form = {
  mnemonic: string;
  layout: string;
  /** Size of the register-sized operand: 0 for byte, 1 for operand-size, 2 for 16/32. */
  size: number;
  /** Immediate bytes; -1 means 2 or 4 depending on the operand size. */
  imm: number;
};

const CONDITIONS: readonly string[] = [
  "o", "no", "b", "ae", "e", "ne", "be", "a",
  "s", "ns", "p", "np", "l", "ge", "le", "g",
];

function conditionName(code: number): string {
  return "j" + (CONDITIONS[code] as string);
}

function setccName(code: number): string {
  return "set" + (CONDITIONS[code] as string);
}

function cmovName(code: number): string {
  return "cmov" + (CONDITIONS[code] as string);
}

const NO_FORM: Form | null = null;

function form(mnemonic: string, layout: string, size: number, imm: number): Form {
  return { mnemonic, layout, size, imm };
}

/**
 * The one-byte opcode map, as forms. Arithmetic families share a layout and differ
 * only in the mnemonic, so they are filled in a loop rather than listed.
 */
function oneByteMap(): (Form | null)[] {
  const map: (Form | null)[] = [];
  for (let i = 0; i < 256; i++) {
    map.push(NO_FORM);
  }
  const alu: { base: number; mnemonic: string }[] = [
    { base: 0x00, mnemonic: "add" },
    { base: 0x08, mnemonic: "or" },
    { base: 0x10, mnemonic: "adc" },
    { base: 0x18, mnemonic: "sbb" },
    { base: 0x20, mnemonic: "and" },
    { base: 0x28, mnemonic: "sub" },
    { base: 0x30, mnemonic: "xor" },
    { base: 0x38, mnemonic: "cmp" },
  ];
  for (const entry of alu) {
    map[entry.base] = form(entry.mnemonic, "rm,reg", 0, 0);
    map[entry.base + 1] = form(entry.mnemonic, "rm,reg", 1, 0);
    map[entry.base + 2] = form(entry.mnemonic, "reg,rm", 0, 0);
    map[entry.base + 3] = form(entry.mnemonic, "reg,rm", 1, 0);
    map[entry.base + 4] = form(entry.mnemonic, "acc,imm", 0, 1);
    map[entry.base + 5] = form(entry.mnemonic, "acc,imm", 1, -1);
  }
  for (let i = 0x50; i <= 0x57; i++) {
    map[i] = form("push", "reg64", 8, 0);
  }
  for (let i = 0x58; i <= 0x5f; i++) {
    map[i] = form("pop", "reg64", 8, 0);
  }
  map[0x63] = form("movsxd", "reg,m32", 8, 0);
  map[0x68] = form("push", "imm", 8, 4);
  map[0x6a] = form("push", "imm", 8, 1);
  map[0x69] = form("imul", "reg,rm,imm", 1, -1);
  map[0x6b] = form("imul", "reg,rm,imm", 1, 1);
  for (let i = 0x70; i <= 0x7f; i++) {
    map[i] = form(conditionName(i & 0xf), "jcc8", 1, 1);
  }
  map[0x80] = form("group1", "rm,imm", 0, 1);
  map[0x81] = form("group1", "rm,imm", 1, -1);
  map[0x83] = form("group1", "rm,imm", 1, 1);
  map[0x84] = form("test", "rm,reg", 0, 0);
  map[0x85] = form("test", "rm,reg", 1, 0);
  map[0x86] = form("xchg", "rm,reg", 0, 0);
  map[0x87] = form("xchg", "rm,reg", 1, 0);
  map[0x88] = form("mov", "rm,reg", 0, 0);
  map[0x89] = form("mov", "rm,reg", 1, 0);
  map[0x8a] = form("mov", "reg,rm", 0, 0);
  map[0x8b] = form("mov", "reg,rm", 1, 0);
  map[0x8d] = form("lea", "reg,mem", 1, 0);
  map[0x8f] = form("pop_rm", "rm", 8, 0);
  map[0x90] = form("nop", "none", 1, 0);
  for (let i = 0x91; i <= 0x97; i++) {
    map[i] = form("xchg", "xchg_acc", 1, 0);
  }
  map[0x98] = form("cbw", "cbw", 1, 0);
  map[0x99] = form("cdq", "cdq", 1, 0);
  map[0x9c] = form("pushfq", "none", 8, 0);
  map[0x9d] = form("popfq", "none", 8, 0);
  map[0xf5] = form("cmc", "none", 1, 0);
  map[0xf8] = form("clc", "none", 1, 0);
  map[0xf9] = form("stc", "none", 1, 0);
  map[0xfc] = form("cld", "none", 1, 0);
  map[0xfd] = form("std", "none", 1, 0);
  map[0xa4] = form("movs", "str", 0, 0);
  map[0xa5] = form("movs", "str", 1, 0);
  map[0xa6] = form("cmps", "str", 0, 0);
  map[0xa7] = form("cmps", "str", 1, 0);
  map[0xaa] = form("stos", "str", 0, 0);
  map[0xab] = form("stos", "str", 1, 0);
  map[0xac] = form("lods", "str", 0, 0);
  map[0xad] = form("lods", "str", 1, 0);
  map[0xae] = form("scas", "str", 0, 0);
  map[0xaf] = form("scas", "str", 1, 0);
  map[0xa8] = form("test", "acc,imm", 0, 1);
  map[0xa9] = form("test", "acc,imm", 1, -1);
  for (let i = 0xb0; i <= 0xb7; i++) {
    map[i] = form("mov", "reg8,imm", 0, 1);
  }
  for (let i = 0xb8; i <= 0xbf; i++) {
    map[i] = form("mov", "reg,imm", 1, 2);
  }
  map[0xc0] = form("group2", "shift,imm", 0, 1);
  map[0xc1] = form("group2", "shift,imm", 1, 1);
  map[0xc3] = form("ret", "none", 1, 0);
  map[0xc9] = form("leave", "none", 8, 0);
  map[0xc6] = form("mov", "rm,imm", 0, 1);
  map[0xc7] = form("mov", "rm,imm", 1, -1);
  map[0xd0] = form("group2", "shift,one", 0, 0);
  map[0xd1] = form("group2", "shift,one", 1, 0);
  map[0xd2] = form("group2", "shift,cl", 0, 0);
  map[0xd3] = form("group2", "shift,cl", 1, 0);
  map[0xe8] = form("call", "jmp32", 1, 4);
  map[0xe9] = form("jmp", "jmp32", 1, 4);
  map[0xeb] = form("jmp", "jmp8", 1, 1);
  map[0xf6] = form("group3", "rm", 0, 1);
  map[0xf7] = form("group3", "rm", 1, -1);
  map[0xfe] = form("group4", "rm", 0, 0);
  map[0xff] = form("group5", "rm", 1, 0);
  return map;
}

const ONE_BYTE: (Form | null)[] = oneByteMap();

/**
 * One-byte opcodes that 64-bit mode does not encode as instructions: push and pop of a
 * segment register (06, 07, 0e, 16, 17, 1e, 1f), the decimal adjusts (27, 2f, 37, 3f),
 * pusha and popa (60, 61), the byte form of group 1 (82), far call (9a), aam, aad, and
 * salc (d4, d5, d6), and far jump (ea). In 64-bit mode 62, c4, and c5 begin an EVEX or
 * VEX encoding, which this decoder reads before this table. A byte the CPU traps on must
 * fail to decode, or a leaf could carry a deliberate trap and still get a verified
 * verdict.
 */
function notInLongMode(): Map<number, string> {
  const out = new Map<number, string>();
  const entries: { op: number; name: string }[] = [
    { op: 0x06, name: "push es" },
    { op: 0x07, name: "pop es" },
    { op: 0x0e, name: "push cs" },
    { op: 0x16, name: "push ss" },
    { op: 0x17, name: "pop ss" },
    { op: 0x1e, name: "push ds" },
    { op: 0x1f, name: "pop ds" },
    { op: 0x27, name: "daa" },
    { op: 0x2f, name: "das" },
    { op: 0x37, name: "aaa" },
    { op: 0x3f, name: "aas" },
    { op: 0x60, name: "pusha" },
    { op: 0x61, name: "popa" },
    { op: 0x82, name: "the byte form of group 1" },
    { op: 0x9a, name: "far call" },
    { op: 0xd4, name: "aam" },
    { op: 0xd5, name: "aad" },
    { op: 0xd6, name: "salc" },
    { op: 0xea, name: "far jump" },
  ];
  for (const entry of entries) {
    out.set(entry.op, entry.name);
  }
  return out;
}

const NOT_IN_LONG_MODE: Map<number, string> = notInLongMode();

/** The group-1 arithmetic mnemonics, by the ModRM /reg field. */
const GROUP1_NAMES: readonly string[] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];

/** The group-2 shift mnemonics, by the ModRM /reg field. */
const GROUP2_NAMES: readonly string[] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "", "sar"];

/** The group-3 mnemonics, by the ModRM /reg field. */
const GROUP3_NAMES: readonly string[] = ["", "", "", "", "mul", "imul", "div", "idiv"];

function widthBytes(rex: Rex): number {
  if (rex.w) return 8;
  if (rex.op16) return 2;
  return 4;
}

/** The size a form asks for: 0 byte, 1 operand-size, 2 word-or-dword. */
function formSize(rex: Rex, size: number): number {
  if (size === 0) return 1;
  if (size === 2) return rex.op16 ? 2 : 4;
  return widthBytes(rex);
}

function fail(cur: Cursor, offset: number, message: string): OracleDecodeFailure {
  return { ok: false, offset, bytesHex: sliceHex(cur.bytes, offset, offset + 8), message };
}

/**
 * Reads a ModRM byte and any SIB byte, displacement, or register it selects, and
 * renders the result as Intel-syntax text.
 */
function effective(
  cur: Cursor,
  rex: Rex,
  size: number,
  xmmRm: boolean = false,
  vecLen: number = 1,
  evexHighRm: boolean = false,
  dispScale: number = 1,
): EffOrFailure {
  const at = cur.pos;
  if (!need(cur, 1)) {
    return fail(cur, at, "truncated ModRM byte");
  }
  const byte = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  const mod = byte >> 6;
  const rmIndex = (byte & 7) | (rex.b ? 8 : 0) | (mod === 3 && xmmRm && evexHighRm ? 16 : 0);
  if (mod === 3) {
    const reg = xmmRm ? vecName(rmIndex, vecLen) : nameOf(rmIndex, size, rex.present);
    return { ok: true, value: { text: reg, reg, size: xmmRm ? vecBytes(vecLen) : size } };
  }
  let base: string | null = null;
  let index: string | null = null;
  let scale = 1;
  let disp = 0;
  let rip = false;
  const addrReg = (idx: number): string => (rex.addr32 === true ? (R32[idx] as string) : (R64[idx] as string));
  const rmLow = byte & 7;
  if (rmLow === 4) {
    if (!need(cur, 1)) {
      return fail(cur, cur.pos, "truncated SIB byte");
    }
    const sib = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    scale = 1 << (sib >> 6);
    const indexLow = (sib >> 3) & 7;
    if (indexLow !== 4 || rex.x) {
      index = addrReg(indexLow | (rex.x ? 8 : 0));
    }
    const baseLow = sib & 7;
    if (baseLow === 5 && mod === 0) {
      const value = little(cur, 4, true);
      if (value === null) {
        return fail(cur, cur.pos, "truncated disp32");
      }
      disp = value;
    } else {
      base = addrReg(baseLow | (rex.b ? 8 : 0));
    }
  } else if (mod === 0 && rmLow === 5) {
    if (rex.addr32 === true) {
      return fail(cur, cur.pos, "eip-relative addressing is not allowed");
    }
    rip = true;
    const value = little(cur, 4, true);
    if (value === null) {
      return fail(cur, cur.pos, "truncated disp32");
    }
    disp = value;
  } else {
    base = addrReg(rmLow | (rex.b ? 8 : 0));
  }
  if (mod === 1) {
    const value = little(cur, 1, true);
    if (value === null) {
      return fail(cur, cur.pos, "truncated disp8");
    }
    disp = value * dispScale;
  } else if (mod === 2) {
    const value = little(cur, 4, true);
    if (value === null) {
      return fail(cur, cur.pos, "truncated disp32");
    }
    disp = value;
  }
  let text = "";
  if (rip) {
    text = "rip" + hexNum(disp);
  } else {
    if (base !== null) {
      text = base;
    }
    if (index !== null) {
      text = text === "" ? index + "*" + String(scale) : text + "+" + index + "*" + String(scale);
    }
    if (disp !== 0) {
      text = text === "" ? hexNum(disp) : text + (disp < 0 ? "" : "+") + hexNum(disp);
    }
    if (text === "") {
      text = "0x0";
    }
  }
  const segTxt = rex.segPrefix !== undefined ? rex.segPrefix + ":" : "";
  return { ok: true, value: { text: sizeText(size) + segTxt + "[" + text + "]", reg: null, size } };
}

function readImm(cur: Cursor, count: number, signed: boolean): number | null {
  return little(cur, count, signed);
}

type SseEntry = {
  mnemonic: string;
  /**
   * Operand layout:
   *   "xmm,xm"   -> xmm(reg), xmm/mem
   *   "xm,xmm"   -> xmm/mem, xmm(reg)
   *   "xmm,xm,i" -> xmm(reg), xmm/mem, imm8
   *   "xmm,gp"   -> xmm(reg), gpr/mem (32 or 64 by REX.W)
   *   "gp,xmm"   -> gpr/mem (32 or 64 by REX.W), xmm(reg)
   *   "g,xm"     -> gpr(reg, 32 or 64 by REX.W), xmm/mem
   *   "g32,x"    -> gpr32(reg), xmm(rm, mod==3 only)
   *   "hl"       -> mod==3 ? movhlps/movlhps : movlps/movhps (xmm, m64)
   *   "m64,xmm"  -> m64(mod!=3 only), xmm(reg)
   */
  layout: string;
  memBytes: number;
};

function sseEntry(mnemonic: string, layout: string, memBytes: number): SseEntry {
  return { mnemonic, layout, memBytes };
}

function buildSseNone(): Map<number, SseEntry> {
  const m = new Map<number, SseEntry>();
  m.set(0x10, sseEntry("movups", "xmm,xm", 16));
  m.set(0x11, sseEntry("movups", "xm,xmm", 16));
  m.set(0x12, sseEntry("movlps", "hl", 8));
  m.set(0x13, sseEntry("movlps", "m64,xmm", 8));
  m.set(0x14, sseEntry("unpcklps", "xmm,xm", 16));
  m.set(0x15, sseEntry("unpckhps", "xmm,xm", 16));
  m.set(0x16, sseEntry("movhps", "hl", 8));
  m.set(0x17, sseEntry("movhps", "m64,xmm", 8));
  m.set(0x28, sseEntry("movaps", "xmm,xm", 16));
  m.set(0x29, sseEntry("movaps", "xm,xmm", 16));
  m.set(0x2e, sseEntry("ucomiss", "xmm,xm", 4));
  m.set(0x2f, sseEntry("comiss", "xmm,xm", 4));
  m.set(0x50, sseEntry("movmskps", "g32,x", 16));
  m.set(0x51, sseEntry("sqrtps", "xmm,xm", 16));
  m.set(0x52, sseEntry("rsqrtps", "xmm,xm", 16));
  m.set(0x53, sseEntry("rcpps", "xmm,xm", 16));
  m.set(0x54, sseEntry("andps", "xmm,xm", 16));
  m.set(0x55, sseEntry("andnps", "xmm,xm", 16));
  m.set(0x56, sseEntry("orps", "xmm,xm", 16));
  m.set(0x57, sseEntry("xorps", "xmm,xm", 16));
  m.set(0x58, sseEntry("addps", "xmm,xm", 16));
  m.set(0x59, sseEntry("mulps", "xmm,xm", 16));
  m.set(0x5a, sseEntry("cvtps2pd", "xmm,xm", 8));
  m.set(0x5b, sseEntry("cvtdq2ps", "xmm,xm", 16));
  m.set(0x5c, sseEntry("subps", "xmm,xm", 16));
  m.set(0x5d, sseEntry("minps", "xmm,xm", 16));
  m.set(0x5e, sseEntry("divps", "xmm,xm", 16));
  m.set(0x5f, sseEntry("maxps", "xmm,xm", 16));
  m.set(0xc2, sseEntry("cmpps", "xmm,xm,i", 16));
  m.set(0xc6, sseEntry("shufps", "xmm,xm,i", 16));
  return m;
}

function buildSseF3(): Map<number, SseEntry> {
  const m = new Map<number, SseEntry>();
  m.set(0x10, sseEntry("movss", "xmm,xm", 4));
  m.set(0x11, sseEntry("movss", "xm,xmm", 4));
  m.set(0x12, sseEntry("movsldup", "xmm,xm", 16));
  m.set(0x16, sseEntry("movshdup", "xmm,xm", 16));
  m.set(0x2a, sseEntry("cvtsi2ss", "xmm,gp", 4));
  m.set(0x2c, sseEntry("cvttss2si", "g,xm", 4));
  m.set(0x2d, sseEntry("cvtss2si", "g,xm", 4));
  m.set(0x51, sseEntry("sqrtss", "xmm,xm", 4));
  m.set(0x52, sseEntry("rsqrtss", "xmm,xm", 4));
  m.set(0x53, sseEntry("rcpss", "xmm,xm", 4));
  m.set(0x58, sseEntry("addss", "xmm,xm", 4));
  m.set(0x59, sseEntry("mulss", "xmm,xm", 4));
  m.set(0x5a, sseEntry("cvtss2sd", "xmm,xm", 4));
  m.set(0x5b, sseEntry("cvttps2dq", "xmm,xm", 16));
  m.set(0x5c, sseEntry("subss", "xmm,xm", 4));
  m.set(0x5d, sseEntry("minss", "xmm,xm", 4));
  m.set(0x5e, sseEntry("divss", "xmm,xm", 4));
  m.set(0x5f, sseEntry("maxss", "xmm,xm", 4));
  m.set(0x6f, sseEntry("movdqu", "xmm,xm", 16));
  m.set(0x70, sseEntry("pshufhw", "xmm,xm,i", 16));
  m.set(0x7e, sseEntry("movq", "xmm,xm", 8));
  m.set(0x7f, sseEntry("movdqu", "xm,xmm", 16));
  m.set(0xc2, sseEntry("cmpss", "xmm,xm,i", 4));
  m.set(0xe6, sseEntry("cvtdq2pd", "xmm,xm", 8));
  return m;
}

function buildSseF2(): Map<number, SseEntry> {
  const m = new Map<number, SseEntry>();
  m.set(0x10, sseEntry("movsd", "xmm,xm", 8));
  m.set(0x11, sseEntry("movsd", "xm,xmm", 8));
  m.set(0x12, sseEntry("movddup", "xmm,xm", 8));
  m.set(0x2a, sseEntry("cvtsi2sd", "xmm,gp", 4));
  m.set(0x2c, sseEntry("cvttsd2si", "g,xm", 8));
  m.set(0x2d, sseEntry("cvtsd2si", "g,xm", 8));
  m.set(0x51, sseEntry("sqrtsd", "xmm,xm", 8));
  m.set(0x58, sseEntry("addsd", "xmm,xm", 8));
  m.set(0x59, sseEntry("mulsd", "xmm,xm", 8));
  m.set(0x5a, sseEntry("cvtsd2ss", "xmm,xm", 8));
  m.set(0x5c, sseEntry("subsd", "xmm,xm", 8));
  m.set(0x5d, sseEntry("minsd", "xmm,xm", 8));
  m.set(0x5e, sseEntry("divsd", "xmm,xm", 8));
  m.set(0x5f, sseEntry("maxsd", "xmm,xm", 8));
  m.set(0x70, sseEntry("pshuflw", "xmm,xm,i", 16));
  m.set(0xc2, sseEntry("cmpsd", "xmm,xm,i", 8));
  m.set(0xe6, sseEntry("cvtpd2dq", "xmm,xm", 16));
  m.set(0xf0, sseEntry("lddqu", "xmm,m128", 16));
  return m;
}

function buildSse66(): Map<number, SseEntry> {
  const m = new Map<number, SseEntry>();
  m.set(0x10, sseEntry("movupd", "xmm,xm", 16));
  m.set(0x11, sseEntry("movupd", "xm,xmm", 16));
  m.set(0x12, sseEntry("movlpd", "xmm,m64", 8));
  m.set(0x13, sseEntry("movlpd", "m64,xmm", 8));
  m.set(0x16, sseEntry("movhpd", "xmm,m64", 8));
  m.set(0x17, sseEntry("movhpd", "m64,xmm", 8));
  m.set(0x28, sseEntry("movapd", "xmm,xm", 16));
  m.set(0x29, sseEntry("movapd", "xm,xmm", 16));
  m.set(0x2e, sseEntry("ucomisd", "xmm,xm", 8));
  m.set(0x2f, sseEntry("comisd", "xmm,xm", 8));
  m.set(0x54, sseEntry("andpd", "xmm,xm", 16));
  m.set(0x55, sseEntry("andnpd", "xmm,xm", 16));
  m.set(0x56, sseEntry("orpd", "xmm,xm", 16));
  m.set(0x57, sseEntry("xorpd", "xmm,xm", 16));
  m.set(0x14, sseEntry("unpcklpd", "xmm,xm", 16));
  m.set(0x15, sseEntry("unpckhpd", "xmm,xm", 16));
  m.set(0x50, sseEntry("movmskpd", "g32,x", 16));
  m.set(0x51, sseEntry("sqrtpd", "xmm,xm", 16));
  m.set(0x58, sseEntry("addpd", "xmm,xm", 16));
  m.set(0x59, sseEntry("mulpd", "xmm,xm", 16));
  m.set(0x5a, sseEntry("cvtpd2ps", "xmm,xm", 16));
  m.set(0x5c, sseEntry("subpd", "xmm,xm", 16));
  m.set(0x5d, sseEntry("minpd", "xmm,xm", 16));
  m.set(0x5e, sseEntry("divpd", "xmm,xm", 16));
  m.set(0x5f, sseEntry("maxpd", "xmm,xm", 16));
  m.set(0xc2, sseEntry("cmppd", "xmm,xm,i", 16));
  m.set(0xc4, sseEntry("pinsrw", "xmm,gp16,i", 2));
  m.set(0xc5, sseEntry("pextrw", "g32,x,i", 16));
  m.set(0xc6, sseEntry("shufpd", "xmm,xm,i", 16));
  m.set(0x5b, sseEntry("cvtps2dq", "xmm,xm", 16));
  m.set(0x60, sseEntry("punpcklbw", "xmm,xm", 16));
  m.set(0x61, sseEntry("punpcklwd", "xmm,xm", 16));
  m.set(0x62, sseEntry("punpckldq", "xmm,xm", 16));
  m.set(0x63, sseEntry("packsswb", "xmm,xm", 16));
  m.set(0x64, sseEntry("pcmpgtb", "xmm,xm", 16));
  m.set(0x65, sseEntry("pcmpgtw", "xmm,xm", 16));
  m.set(0x66, sseEntry("pcmpgtd", "xmm,xm", 16));
  m.set(0x67, sseEntry("packuswb", "xmm,xm", 16));
  m.set(0x68, sseEntry("punpckhbw", "xmm,xm", 16));
  m.set(0x69, sseEntry("punpckhwd", "xmm,xm", 16));
  m.set(0x6a, sseEntry("punpckhdq", "xmm,xm", 16));
  m.set(0x6b, sseEntry("packssdw", "xmm,xm", 16));
  m.set(0x6c, sseEntry("punpcklqdq", "xmm,xm", 16));
  m.set(0x6d, sseEntry("punpckhqdq", "xmm,xm", 16));
  m.set(0x6e, sseEntry("movd", "xmm,gp", 4));
  m.set(0x6f, sseEntry("movdqa", "xmm,xm", 16));
  m.set(0x70, sseEntry("pshufd", "xmm,xm,i", 16));
  m.set(0x71, sseEntry("psrlw", "xm,i", 16));
  m.set(0x72, sseEntry("psrld", "xm,i", 16));
  m.set(0x73, sseEntry("psrldq", "xm,i", 16));
  m.set(0x74, sseEntry("pcmpeqb", "xmm,xm", 16));
  m.set(0x75, sseEntry("pcmpeqw", "xmm,xm", 16));
  m.set(0x76, sseEntry("pcmpeqd", "xmm,xm", 16));
  m.set(0x7e, sseEntry("movd", "gp,xmm", 4));
  m.set(0x7f, sseEntry("movdqa", "xm,xmm", 16));
  m.set(0xd1, sseEntry("psrlw", "xmm,xm", 16));
  m.set(0xd2, sseEntry("psrld", "xmm,xm", 16));
  m.set(0xd3, sseEntry("psrlq", "xmm,xm", 16));
  m.set(0xd4, sseEntry("paddq", "xmm,xm", 16));
  m.set(0xd5, sseEntry("pmullw", "xmm,xm", 16));
  m.set(0xd6, sseEntry("movq", "xm,xmm", 8));
  m.set(0xd7, sseEntry("pmovmskb", "g32,x", 16));
  m.set(0xd8, sseEntry("psubusb", "xmm,xm", 16));
  m.set(0xd9, sseEntry("psubusw", "xmm,xm", 16));
  m.set(0xda, sseEntry("pminub", "xmm,xm", 16));
  m.set(0xdb, sseEntry("pand", "xmm,xm", 16));
  m.set(0xdc, sseEntry("paddusb", "xmm,xm", 16));
  m.set(0xdd, sseEntry("paddusw", "xmm,xm", 16));
  m.set(0xde, sseEntry("pmaxub", "xmm,xm", 16));
  m.set(0xdf, sseEntry("pandn", "xmm,xm", 16));
  m.set(0xe0, sseEntry("pavgb", "xmm,xm", 16));
  m.set(0xe1, sseEntry("psraw", "xmm,xm", 16));
  m.set(0xe2, sseEntry("psrad", "xmm,xm", 16));
  m.set(0xe3, sseEntry("pavgw", "xmm,xm", 16));
  m.set(0xe4, sseEntry("pmulhuw", "xmm,xm", 16));
  m.set(0xe5, sseEntry("pmulhw", "xmm,xm", 16));
  m.set(0xe6, sseEntry("cvttpd2dq", "xmm,xm", 16));
  m.set(0xe8, sseEntry("psubsb", "xmm,xm", 16));
  m.set(0xe9, sseEntry("psubsw", "xmm,xm", 16));
  m.set(0xea, sseEntry("pminsw", "xmm,xm", 16));
  m.set(0xeb, sseEntry("por", "xmm,xm", 16));
  m.set(0xec, sseEntry("paddsb", "xmm,xm", 16));
  m.set(0xed, sseEntry("paddsw", "xmm,xm", 16));
  m.set(0xee, sseEntry("pmaxsw", "xmm,xm", 16));
  m.set(0xef, sseEntry("pxor", "xmm,xm", 16));
  m.set(0xf1, sseEntry("psllw", "xmm,xm", 16));
  m.set(0xf2, sseEntry("pslld", "xmm,xm", 16));
  m.set(0xf3, sseEntry("psllq", "xmm,xm", 16));
  m.set(0xf4, sseEntry("pmuludq", "xmm,xm", 16));
  m.set(0xf5, sseEntry("pmaddwd", "xmm,xm", 16));
  m.set(0xf6, sseEntry("psadbw", "xmm,xm", 16));
  m.set(0xf8, sseEntry("psubb", "xmm,xm", 16));
  m.set(0xf9, sseEntry("psubw", "xmm,xm", 16));
  m.set(0xfa, sseEntry("psubd", "xmm,xm", 16));
  m.set(0xfb, sseEntry("psubq", "xmm,xm", 16));
  m.set(0xfc, sseEntry("paddb", "xmm,xm", 16));
  m.set(0xfd, sseEntry("paddw", "xmm,xm", 16));
  m.set(0xfe, sseEntry("paddd", "xmm,xm", 16));
  return m;
}

const SSE_NONE: Map<number, SseEntry> = buildSseNone();
const SSE_F3: Map<number, SseEntry> = buildSseF3();
const SSE_F2: Map<number, SseEntry> = buildSseF2();
const SSE_66: Map<number, SseEntry> = buildSse66();

function decodeSseOracle(
  cur: Cursor,
  offset: number,
  rex: Rex,
  at: number,
  op2: number,
  entry: SseEntry,
): InsnOrFailure {
  const layout = entry.layout;
  if (layout === "xmm,xm" || layout === "xm,xmm" || layout === "xmm,xm,i") {
    const eff = effective(cur, rex, entry.memBytes, true);
    if (eff.ok === false) return eff;
    const reg = RXMM[(((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0)] as string;
    if (layout === "xm,xmm") {
      return finish(cur, offset, entry.mnemonic, eff.value.text + "," + reg);
    }
    if (layout === "xmm,xm,i") {
      const imm = readImm(cur, 1, false);
      if (imm === null) return fail(cur, cur.pos, "truncated imm8");
      return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text + "," + hexNum(imm));
    }
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text);
  }
  if (layout === "hl") {
    const eff = effective(cur, rex, entry.memBytes, true);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[at + 1] as number;
    const reg = RXMM[((modrm >> 3) & 7) | (rex.r ? 8 : 0)] as string;
    const isReg = (modrm >> 6) === 3;
    const name = op2 === 0x12 ? (isReg ? "movhlps" : "movlps") : (isReg ? "movlhps" : "movhps");
    return finish(cur, offset, name, reg + "," + eff.value.text);
  }
  if (layout === "xmm,m64" || layout === "xmm,m128") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
      return fail(cur, offset, entry.mnemonic + " load requires a memory operand");
    }
    const eff = effective(cur, rex, entry.memBytes, false);
    if (eff.ok === false) return eff;
    const reg = RXMM[(((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0)] as string;
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text);
  }
  if (layout === "m64,xmm") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
      return fail(cur, offset, entry.mnemonic + " store requires a memory operand");
    }
    const eff = effective(cur, rex, 8, false);
    if (eff.ok === false) return eff;
    const reg = RXMM[(((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0)] as string;
    return finish(cur, offset, entry.mnemonic, eff.value.text + "," + reg);
  }
  if (layout === "xmm,gp16,i") {
    if (rex.w) return fail(cur, offset, entry.mnemonic + " does not take REX.W");
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const isReg = ((cur.bytes[cur.pos] as number) >> 6) === 3;
    const eff = effective(cur, rex, isReg ? 4 : 2, false);
    if (eff.ok === false) return eff;
    const reg = RXMM[(((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0)] as string;
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text + "," + hexNum(imm));
  }
  if (layout === "xmm,gp" || layout === "gp,xmm") {
    const gprBytes = rex.w ? 8 : 4;
    const eff = effective(cur, rex, gprBytes, false);
    if (eff.ok === false) return eff;
    const reg = RXMM[(((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0)] as string;
    const name = entry.mnemonic === "movd" && rex.w ? "movq" : entry.mnemonic;
    return finish(
      cur,
      offset,
      name,
      layout === "xmm,gp" ? reg + "," + eff.value.text : eff.value.text + "," + reg,
    );
  }
  if (layout === "g,xm") {
    const gprBytes = rex.w ? 8 : 4;
    const eff = effective(cur, rex, entry.memBytes, true);
    if (eff.ok === false) return eff;
    const reg = nameOf((((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0), gprBytes, rex.present);
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text);
  }
  if (layout === "g32,x") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) !== 3) {
      return fail(cur, offset, entry.mnemonic + " requires a register operand");
    }
    const eff = effective(cur, rex, 16, true);
    if (eff.ok === false) return eff;
    const reg = nameOf((((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0), 4, rex.present);
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text);
  }
  if (layout === "g32,x,i") {
    if (rex.w) return fail(cur, offset, entry.mnemonic + " does not take REX.W");
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) !== 3) {
      return fail(cur, offset, entry.mnemonic + " requires a register operand");
    }
    const eff = effective(cur, rex, 16, true);
    if (eff.ok === false) return eff;
    const reg = nameOf((((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0), 4, rex.present);
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text + "," + hexNum(imm));
  }
  if (layout === "gp8,xmm,i" || layout === "m16,xmm,i" || layout === "gp,xmm,i") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const isReg = ((cur.bytes[cur.pos] as number) >> 6) === 3;
    if (layout === "m16,xmm,i" && isReg) {
      return fail(cur, offset, entry.mnemonic + " requires a memory destination operand");
    }
    const rmBytes =
      layout === "gp8,xmm,i"
        ? isReg
          ? 4
          : 1
        : layout === "m16,xmm,i"
          ? 2
          : rex.w
            ? 8
            : 4;
    const eff = effective(cur, rex, rmBytes, false);
    if (eff.ok === false) return eff;
    const reg = RXMM[(((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0)] as string;
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, entry.mnemonic, eff.value.text + "," + reg + "," + hexNum(imm));
  }
  if (layout === "xmm,gp8,i" || layout === "xmm,gp,i") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const isReg = ((cur.bytes[cur.pos] as number) >> 6) === 3;
    const rmBytes = layout === "xmm,gp8,i" ? (isReg ? 4 : 1) : rex.w ? 8 : 4;
    const eff = effective(cur, rex, rmBytes, false);
    if (eff.ok === false) return eff;
    const reg = RXMM[(((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0)] as string;
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text + "," + hexNum(imm));
  }
  if (layout === "xm,i") {
    // The r/m field names the destination and the /reg field selects the form.
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const modrm = cur.bytes[cur.pos] as number;
    const group = (modrm >> 3) & 7;
    let mn: string | null = null;
    if (op2 === 0x71) {
      if (group === 2) mn = "psrlw";
      else if (group === 4) mn = "psraw";
      else if (group === 6) mn = "psllw";
    } else if (op2 === 0x72) {
      if (group === 2) mn = "psrld";
      else if (group === 4) mn = "psrad";
      else if (group === 6) mn = "pslld";
    } else if (op2 === 0x73) {
      if (group === 2) mn = "psrlq";
      else if (group === 3) mn = "psrldq";
      else if (group === 6) mn = "psllq";
      else if (group === 7) mn = "pslldq";
    }
    if (mn === null) {
      return fail(cur, offset, "group-" + String(op2 === 0x71 ? 12 : op2 === 0x72 ? 13 : 14) + " /" + String(group) + " is not a form this decoder knows");
    }
    if ((modrm >> 6) !== 3) {
      return fail(cur, offset, mn + " requires a register operand");
    }
    const eff = effective(cur, rex, 16, true);
    if (eff.ok === false) return eff;
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, mn, eff.value.text + "," + hexNum(imm));
  }
  return fail(cur, offset, "unsupported SSE layout " + layout);
}

/** The two-byte opcode map (0f xx). Every entry is a form or a named refusal. */
const STRING_FORMS: Map<number, string> = stringForms();

function stringForms(): Map<number, string> {
  const out = new Map<number, string>();
  out.set(0xa4, "movs");
  out.set(0xa5, "movs");
  out.set(0xa6, "cmps");
  out.set(0xa7, "cmps");
  out.set(0xaa, "stos");
  out.set(0xab, "stos");
  out.set(0xac, "lods");
  out.set(0xad, "lods");
  out.set(0xae, "scas");
  out.set(0xaf, "scas");
  return out;
}

const RYMM: readonly string[] = [
  "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
  "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
  "ymm16", "ymm17", "ymm18", "ymm19", "ymm20", "ymm21", "ymm22", "ymm23",
  "ymm24", "ymm25", "ymm26", "ymm27", "ymm28", "ymm29", "ymm30", "ymm31",
];
const RZMM: readonly string[] = [
  "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
  "zmm8", "zmm9", "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15",
  "zmm16", "zmm17", "zmm18", "zmm19", "zmm20", "zmm21", "zmm22", "zmm23",
  "zmm24", "zmm25", "zmm26", "zmm27", "zmm28", "zmm29", "zmm30", "zmm31",
];
const RK: readonly string[] = ["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"];

/** The vector register at an index, spelled at the length the encoding asks for. */
function vecName(index: number, ll: number): string {
  if (ll === 4) return RZMM[index] as string;
  if (ll === 2) return RYMM[index] as string;
  return RXMM[index] as string;
}

function vecBytes(ll: number): number {
  return ll === 4 ? 64 : ll === 2 ? 32 : 16;
}

/** A VEX or EVEX prefix, read from its own fields. */
type VecRead = {
  map: number;
  pp: number;
  w: boolean;
  ll: number;
  vvvv: number;
  r: boolean;
  x: boolean;
  b: boolean;
  r2: boolean;
  evex: boolean;
  aaa: number;
  zeroing: boolean;
  broadcast: boolean;
};

/** A copy of the prefix in the shape `effective` reads registers and addresses from. */
function vecRex(st: VecRead): Rex {
  return {
    present: false,
    w: st.w,
    r: st.r,
    x: st.x,
    b: st.b,
    op16: false,
    f3: false,
    f2: false,
    lock: false,
  };
}

type VecFormO = {
  map: number;
  opcode: number;
  pp: number;
  w: number;
  mnemonic: string;
  layout: string;
  encoding: string;
  ll: number;
  bcstElem?: 4 | 8;
  tupleDisp?: number;
  minLl?: 2;
  noMask?: boolean;
};

const VECTOR_FORMS_O: readonly VecFormO[] = [
  { map: 1, opcode: 0xdb, pp: 1, w: -1, mnemonic: "vpand", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xdf, pp: 1, w: -1, mnemonic: "vpandn", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xeb, pp: 1, w: -1, mnemonic: "vpor", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xef, pp: 1, w: -1, mnemonic: "vpxor", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x74, pp: 1, w: -1, mnemonic: "vpcmpeqb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x75, pp: 1, w: -1, mnemonic: "vpcmpeqw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x76, pp: 1, w: -1, mnemonic: "vpcmpeqd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x29, pp: 1, w: -1, mnemonic: "vpcmpeqq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x64, pp: 1, w: -1, mnemonic: "vpcmpgtb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x65, pp: 1, w: -1, mnemonic: "vpcmpgtw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x66, pp: 1, w: -1, mnemonic: "vpcmpgtd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x37, pp: 1, w: -1, mnemonic: "vpcmpgtq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfc, pp: 1, w: -1, mnemonic: "vpaddb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfd, pp: 1, w: -1, mnemonic: "vpaddw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfe, pp: 1, w: -1, mnemonic: "vpaddd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd4, pp: 1, w: -1, mnemonic: "vpaddq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf8, pp: 1, w: -1, mnemonic: "vpsubb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf9, pp: 1, w: -1, mnemonic: "vpsubw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfa, pp: 1, w: -1, mnemonic: "vpsubd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xfb, pp: 1, w: -1, mnemonic: "vpsubq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xdc, pp: 1, w: -1, mnemonic: "vpaddusb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xdd, pp: 1, w: -1, mnemonic: "vpaddusw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd8, pp: 1, w: -1, mnemonic: "vpsubusb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd9, pp: 1, w: -1, mnemonic: "vpsubusw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xec, pp: 1, w: -1, mnemonic: "vpaddsb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xed, pp: 1, w: -1, mnemonic: "vpaddsw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe8, pp: 1, w: -1, mnemonic: "vpsubsb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe9, pp: 1, w: -1, mnemonic: "vpsubsw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xda, pp: 1, w: -1, mnemonic: "vpminub", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3a, pp: 1, w: -1, mnemonic: "vpminuw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3b, pp: 1, w: -1, mnemonic: "vpminud", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x38, pp: 1, w: -1, mnemonic: "vpminsb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xea, pp: 1, w: -1, mnemonic: "vpminsw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x39, pp: 1, w: -1, mnemonic: "vpminsd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xde, pp: 1, w: -1, mnemonic: "vpmaxub", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3e, pp: 1, w: -1, mnemonic: "vpmaxuw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3f, pp: 1, w: -1, mnemonic: "vpmaxud", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3c, pp: 1, w: -1, mnemonic: "vpmaxsb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xee, pp: 1, w: -1, mnemonic: "vpmaxsw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x3d, pp: 1, w: -1, mnemonic: "vpmaxsd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd5, pp: 1, w: -1, mnemonic: "vpmullw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x40, pp: 1, w: -1, mnemonic: "vpmulld", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x41, pp: 1, w: -1, mnemonic: "vphminposuw", layout: "vvec2", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0xf4, pp: 1, w: -1, mnemonic: "vpmuludq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf5, pp: 1, w: -1, mnemonic: "vpmaddwd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf6, pp: 1, w: -1, mnemonic: "vpsadbw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe0, pp: 1, w: -1, mnemonic: "vpavgb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe3, pp: 1, w: -1, mnemonic: "vpavgw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe4, pp: 1, w: -1, mnemonic: "vpmulhuw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe5, pp: 1, w: -1, mnemonic: "vpmulhw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x04, pp: 1, w: -1, mnemonic: "vpmaddubsw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x0b, pp: 1, w: -1, mnemonic: "vpmulhrsw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x1c, pp: 1, w: -1, mnemonic: "vpabsb", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x1d, pp: 1, w: -1, mnemonic: "vpabsw", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x1e, pp: 1, w: -1, mnemonic: "vpabsd", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x20, pp: 1, w: -1, mnemonic: "vpmovsxbw", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x21, pp: 1, w: -1, mnemonic: "vpmovsxbd", layout: "vvec2_widen4", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x22, pp: 1, w: -1, mnemonic: "vpmovsxbq", layout: "vvec2_widen8", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x23, pp: 1, w: -1, mnemonic: "vpmovsxwd", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x24, pp: 1, w: -1, mnemonic: "vpmovsxwq", layout: "vvec2_widen4", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x25, pp: 1, w: -1, mnemonic: "vpmovsxdq", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x30, pp: 1, w: -1, mnemonic: "vpmovzxbw", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x31, pp: 1, w: -1, mnemonic: "vpmovzxbd", layout: "vvec2_widen4", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x32, pp: 1, w: -1, mnemonic: "vpmovzxbq", layout: "vvec2_widen8", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x33, pp: 1, w: -1, mnemonic: "vpmovzxwd", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x34, pp: 1, w: -1, mnemonic: "vpmovzxwq", layout: "vvec2_widen4", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x35, pp: 1, w: -1, mnemonic: "vpmovzxdq", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x13, pp: 1, w: 0, mnemonic: "vcvtph2ps", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x1d, pp: 1, w: 0, mnemonic: "vcvtps2ph", layout: "vcvtps2ph", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x00, pp: 1, w: -1, mnemonic: "vpshufb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 1, w: -1, mnemonic: "vpshufd", layout: "vvec2imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 3, w: -1, mnemonic: "vpshuflw", layout: "vvec2imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 2, w: -1, mnemonic: "vpshufhw", layout: "vvec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x0f, pp: 1, w: -1, mnemonic: "vpalignr", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x60, pp: 1, w: -1, mnemonic: "vpunpcklbw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x61, pp: 1, w: -1, mnemonic: "vpunpcklwd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x62, pp: 1, w: -1, mnemonic: "vpunpckldq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6c, pp: 1, w: -1, mnemonic: "vpunpcklqdq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x68, pp: 1, w: -1, mnemonic: "vpunpckhbw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x69, pp: 1, w: -1, mnemonic: "vpunpckhwd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6a, pp: 1, w: -1, mnemonic: "vpunpckhdq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6d, pp: 1, w: -1, mnemonic: "vpunpckhqdq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x63, pp: 1, w: -1, mnemonic: "vpacksswb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x67, pp: 1, w: -1, mnemonic: "vpackuswb", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6b, pp: 1, w: -1, mnemonic: "vpackssdw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x2b, pp: 1, w: -1, mnemonic: "vpackusdw", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x00, pp: 1, w: 1, mnemonic: "vpermq", layout: "vvec2imm", encoding: "vex", ll: 2 },
  { map: 2, opcode: 0x16, pp: 1, w: 0, mnemonic: "vpermps", layout: "vec3", encoding: "vex", ll: 2 },
  { map: 2, opcode: 0x36, pp: 1, w: 0, mnemonic: "vpermd", layout: "vec3", encoding: "vex", ll: 2 },
  { map: 3, opcode: 0x0e, pp: 1, w: -1, mnemonic: "vpblendw", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x4c, pp: 1, w: 0, mnemonic: "vpblendvb", layout: "vvec4_is4", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x46, pp: 1, w: 0, mnemonic: "vperm2i128", layout: "vvec3imm", encoding: "vex", ll: 2 },
  { map: 3, opcode: 0x38, pp: 1, w: 0, mnemonic: "vinserti128", layout: "vinsert128", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x71, pp: 1, w: -1, mnemonic: "vpsrlw", layout: "vshiftimm_vex", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x72, pp: 1, w: -1, mnemonic: "vpsrld", layout: "vshiftimm_vex", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x73, pp: 1, w: -1, mnemonic: "vpsrldq", layout: "vshiftimm_vex", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd1, pp: 1, w: -1, mnemonic: "vpsrlw", layout: "vvec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd2, pp: 1, w: -1, mnemonic: "vpsrld", layout: "vvec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd3, pp: 1, w: -1, mnemonic: "vpsrlq", layout: "vvec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe1, pp: 1, w: -1, mnemonic: "vpsraw", layout: "vvec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe2, pp: 1, w: -1, mnemonic: "vpsrad", layout: "vvec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf1, pp: 1, w: -1, mnemonic: "vpsllw", layout: "vvec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf2, pp: 1, w: -1, mnemonic: "vpslld", layout: "vvec3_cnt128", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xf3, pp: 1, w: -1, mnemonic: "vpsllq", layout: "vvec3_cnt128", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x45, pp: 1, w: 0, mnemonic: "vpsrlvd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x45, pp: 1, w: 1, mnemonic: "vpsrlvq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x46, pp: 1, w: 0, mnemonic: "vpsravd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x47, pp: 1, w: 0, mnemonic: "vpsllvd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x47, pp: 1, w: 1, mnemonic: "vpsllvq", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x17, pp: 1, w: 0, mnemonic: "vptest", layout: "vvptest", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xd7, pp: 1, w: -1, mnemonic: "vpmovmskb", layout: "vgprfromvec", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6e, pp: 1, w: 0, mnemonic: "vmovd", layout: "vvectogpr", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6e, pp: 1, w: 1, mnemonic: "vmovq", layout: "vvectogpr", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7e, pp: 1, w: 0, mnemonic: "vmovd", layout: "vgprdstvecsrc", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7e, pp: 1, w: 1, mnemonic: "vmovq", layout: "vgprdstvecsrc", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 1, w: -1, mnemonic: "vmovdqa", layout: "vload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 1, w: -1, mnemonic: "vmovdqa", layout: "vstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 2, w: -1, mnemonic: "vmovdqu", layout: "vload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 2, w: -1, mnemonic: "vmovdqu", layout: "vstore", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x78, pp: 1, w: 0, mnemonic: "vpbroadcastb", layout: "vbcast8", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x79, pp: 1, w: 0, mnemonic: "vpbroadcastw", layout: "vbcast16", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x58, pp: 1, w: 0, mnemonic: "vpbroadcastd", layout: "vbcast32", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x59, pp: 1, w: 0, mnemonic: "vpbroadcastq", layout: "vbcast64", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x5a, pp: 1, w: 0, mnemonic: "vbroadcasti128", layout: "vbcast128", encoding: "vex", ll: 2 },
  { map: 3, opcode: 0x39, pp: 1, w: 0, mnemonic: "vextracti128", layout: "vextract", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x77, pp: 0, w: 0, mnemonic: "vzeroupper", layout: "vzero", encoding: "vex", ll: 1 },
  // VEX-128 hardware crypto: AVX+AES (`vaes*`) and AVX+PCLMULQDQ (`vpclmulqdq`).
  { map: 2, opcode: 0xdb, pp: 1, w: -1, mnemonic: "vaesimc", layout: "vvec2", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xdc, pp: 1, w: -1, mnemonic: "vaesenc", layout: "vec3", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xdd, pp: 1, w: -1, mnemonic: "vaesenclast", layout: "vec3", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xde, pp: 1, w: -1, mnemonic: "vaesdec", layout: "vec3", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xdf, pp: 1, w: -1, mnemonic: "vaesdeclast", layout: "vec3", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0xdf, pp: 1, w: -1, mnemonic: "vaeskeygenassist", layout: "vvec2imm", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x44, pp: 1, w: -1, mnemonic: "vpclmulqdq", layout: "vvec3imm", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf2, pp: 0, w: -1, mnemonic: "andn", layout: "vbmi_andn", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf5, pp: 0, w: -1, mnemonic: "bzhi", layout: "vbmi", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf5, pp: 2, w: -1, mnemonic: "pext", layout: "vbmi_andn", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf5, pp: 3, w: -1, mnemonic: "pdep", layout: "vbmi_andn", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf7, pp: 0, w: -1, mnemonic: "bextr", layout: "vbmi", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf7, pp: 1, w: -1, mnemonic: "shlx", layout: "vbmi", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf7, pp: 2, w: -1, mnemonic: "sarx", layout: "vbmi", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf7, pp: 3, w: -1, mnemonic: "shrx", layout: "vbmi", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf6, pp: 3, w: -1, mnemonic: "mulx", layout: "vbmi_mulx", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0xf0, pp: 3, w: -1, mnemonic: "rorx", layout: "vbmi_rorx", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xf3, pp: 0, w: -1, mnemonic: "blsr", layout: "vbmi_unary", encoding: "vex", ll: 1 },
  // AVX / AVX2 FP, scalar, shuffle, broadcast, and FMA3 forms (VEX-encoded).
  { map: 1, opcode: 0x10, pp: 0, w: -1, mnemonic: "vmovups", layout: "vload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x11, pp: 0, w: -1, mnemonic: "vmovups", layout: "vstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x10, pp: 1, w: -1, mnemonic: "vmovupd", layout: "vload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x11, pp: 1, w: -1, mnemonic: "vmovupd", layout: "vstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x10, pp: 2, w: -1, mnemonic: "vmovss", layout: "vmov_scalar_load4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x11, pp: 2, w: -1, mnemonic: "vmovss", layout: "vmov_scalar_store4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x10, pp: 3, w: -1, mnemonic: "vmovsd", layout: "vmov_scalar_load8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x11, pp: 3, w: -1, mnemonic: "vmovsd", layout: "vmov_scalar_store8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x28, pp: 0, w: -1, mnemonic: "vmovaps", layout: "vload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x29, pp: 0, w: -1, mnemonic: "vmovaps", layout: "vstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x28, pp: 1, w: -1, mnemonic: "vmovapd", layout: "vload", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x29, pp: 1, w: -1, mnemonic: "vmovapd", layout: "vstore", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x12, pp: 2, w: -1, mnemonic: "vmovsldup", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x12, pp: 3, w: -1, mnemonic: "vmovddup", layout: "vvec2_ddup", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x16, pp: 2, w: -1, mnemonic: "vmovshdup", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x7e, pp: 2, w: -1, mnemonic: "vmovq", layout: "vmovq_load", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0xd6, pp: 1, w: -1, mnemonic: "vmovq", layout: "vmovq_store", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x14, pp: 0, w: -1, mnemonic: "vunpcklps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x14, pp: 1, w: -1, mnemonic: "vunpcklpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x15, pp: 0, w: -1, mnemonic: "vunpckhps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x15, pp: 1, w: -1, mnemonic: "vunpckhpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x2e, pp: 0, w: -1, mnemonic: "vucomiss", layout: "vcomi4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2e, pp: 1, w: -1, mnemonic: "vucomisd", layout: "vcomi8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2f, pp: 0, w: -1, mnemonic: "vcomiss", layout: "vcomi4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2f, pp: 1, w: -1, mnemonic: "vcomisd", layout: "vcomi8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x50, pp: 0, w: -1, mnemonic: "vmovmskps", layout: "vgprfromvec", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x50, pp: 1, w: -1, mnemonic: "vmovmskpd", layout: "vgprfromvec", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x51, pp: 0, w: -1, mnemonic: "vsqrtps", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x51, pp: 1, w: -1, mnemonic: "vsqrtpd", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x51, pp: 2, w: -1, mnemonic: "vsqrtss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x51, pp: 3, w: -1, mnemonic: "vsqrtsd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x54, pp: 0, w: -1, mnemonic: "vandps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x54, pp: 1, w: -1, mnemonic: "vandpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x55, pp: 0, w: -1, mnemonic: "vandnps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x55, pp: 1, w: -1, mnemonic: "vandnpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x56, pp: 0, w: -1, mnemonic: "vorps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x56, pp: 1, w: -1, mnemonic: "vorpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x57, pp: 0, w: -1, mnemonic: "vxorps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x57, pp: 1, w: -1, mnemonic: "vxorpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x58, pp: 0, w: -1, mnemonic: "vaddps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x58, pp: 1, w: -1, mnemonic: "vaddpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x58, pp: 2, w: -1, mnemonic: "vaddss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x58, pp: 3, w: -1, mnemonic: "vaddsd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x59, pp: 0, w: -1, mnemonic: "vmulps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x59, pp: 1, w: -1, mnemonic: "vmulpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x59, pp: 2, w: -1, mnemonic: "vmulss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x59, pp: 3, w: -1, mnemonic: "vmulsd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5c, pp: 0, w: -1, mnemonic: "vsubps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5c, pp: 1, w: -1, mnemonic: "vsubpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5c, pp: 2, w: -1, mnemonic: "vsubss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5c, pp: 3, w: -1, mnemonic: "vsubsd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5d, pp: 0, w: -1, mnemonic: "vminps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5d, pp: 1, w: -1, mnemonic: "vminpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5d, pp: 2, w: -1, mnemonic: "vminss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5d, pp: 3, w: -1, mnemonic: "vminsd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5e, pp: 0, w: -1, mnemonic: "vdivps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5e, pp: 1, w: -1, mnemonic: "vdivpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5e, pp: 2, w: -1, mnemonic: "vdivss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5e, pp: 3, w: -1, mnemonic: "vdivsd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5f, pp: 0, w: -1, mnemonic: "vmaxps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5f, pp: 1, w: -1, mnemonic: "vmaxpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5f, pp: 2, w: -1, mnemonic: "vmaxss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5f, pp: 3, w: -1, mnemonic: "vmaxsd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2a, pp: 2, w: -1, mnemonic: "vcvtsi2ss", layout: "vcvt_si2fp", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2a, pp: 3, w: -1, mnemonic: "vcvtsi2sd", layout: "vcvt_si2fp", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2c, pp: 2, w: -1, mnemonic: "vcvttss2si", layout: "vcvt_fp2si4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2c, pp: 3, w: -1, mnemonic: "vcvttsd2si", layout: "vcvt_fp2si8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2d, pp: 2, w: -1, mnemonic: "vcvtss2si", layout: "vcvt_fp2si4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x2d, pp: 3, w: -1, mnemonic: "vcvtsd2si", layout: "vcvt_fp2si8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5a, pp: 0, w: -1, mnemonic: "vcvtps2pd", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5a, pp: 1, w: -1, mnemonic: "vcvtpd2ps", layout: "vvec2_narrow", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5a, pp: 2, w: -1, mnemonic: "vcvtss2sd", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5a, pp: 3, w: -1, mnemonic: "vcvtsd2ss", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x5b, pp: 0, w: -1, mnemonic: "vcvtdq2ps", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5b, pp: 1, w: -1, mnemonic: "vcvtps2dq", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0x5b, pp: 2, w: -1, mnemonic: "vcvttps2dq", layout: "vvec2", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe6, pp: 1, w: -1, mnemonic: "vcvttpd2dq", layout: "vvec2_narrow", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe6, pp: 2, w: -1, mnemonic: "vcvtdq2pd", layout: "vvec2_widen", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xe6, pp: 3, w: -1, mnemonic: "vcvtpd2dq", layout: "vvec2_narrow", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xc2, pp: 0, w: -1, mnemonic: "vcmpps", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xc2, pp: 1, w: -1, mnemonic: "vcmppd", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xc2, pp: 2, w: -1, mnemonic: "vcmpss", layout: "vvec3imm_s4", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0xc2, pp: 3, w: -1, mnemonic: "vcmpsd", layout: "vvec3imm_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0xc6, pp: 0, w: -1, mnemonic: "vshufps", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 1, opcode: 0xc6, pp: 1, w: -1, mnemonic: "vshufpd", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x18, pp: 1, w: 0, mnemonic: "vbroadcastss", layout: "vbcast32", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x19, pp: 1, w: 0, mnemonic: "vbroadcastsd", layout: "vbcast64", encoding: "vex", ll: 2 },
  { map: 2, opcode: 0x1a, pp: 1, w: 0, mnemonic: "vbroadcastf128", layout: "vbcast128", encoding: "vex", ll: 2 },
  { map: 2, opcode: 0x0c, pp: 1, w: 0, mnemonic: "vpermilps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x0d, pp: 1, w: 0, mnemonic: "vpermilpd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x04, pp: 1, w: 0, mnemonic: "vpermilps", layout: "vvec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x05, pp: 1, w: 0, mnemonic: "vpermilpd", layout: "vvec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x00, pp: 1, w: 1, mnemonic: "vpermq", layout: "vvec2imm", encoding: "vex", ll: 2 },
  { map: 3, opcode: 0x01, pp: 1, w: 1, mnemonic: "vpermpd", layout: "vvec2imm", encoding: "vex", ll: 2 },
  { map: 3, opcode: 0x06, pp: 1, w: 0, mnemonic: "vperm2f128", layout: "vvec3imm", encoding: "vex", ll: 2 },
  { map: 3, opcode: 0x18, pp: 1, w: 0, mnemonic: "vinsertf128", layout: "vinsert128", encoding: "vex", ll: 2 },
  { map: 3, opcode: 0x19, pp: 1, w: 0, mnemonic: "vextractf128", layout: "vextract", encoding: "vex", ll: 2 },
  { map: 3, opcode: 0x02, pp: 1, w: 0, mnemonic: "vpblendd", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x0c, pp: 1, w: 0, mnemonic: "vblendps", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x0d, pp: 1, w: 0, mnemonic: "vblendpd", layout: "vvec3imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x4a, pp: 1, w: 0, mnemonic: "vblendvps", layout: "vvec4_is4", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x4b, pp: 1, w: 0, mnemonic: "vblendvpd", layout: "vvec4_is4", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x16, pp: 1, w: 0, mnemonic: "vpextrd", layout: "vvpextr_gpr", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x16, pp: 1, w: 1, mnemonic: "vpextrq", layout: "vvpextr_gpr", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x22, pp: 1, w: 0, mnemonic: "vpinsrd", layout: "vvpinsr_gpr", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x22, pp: 1, w: 1, mnemonic: "vpinsrq", layout: "vvpinsr_gpr", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x08, pp: 1, w: 0, mnemonic: "vroundps", layout: "vvec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x09, pp: 1, w: 0, mnemonic: "vroundpd", layout: "vvec2imm", encoding: "vex", ll: 0 },
  { map: 3, opcode: 0x0a, pp: 1, w: 0, mnemonic: "vroundss", layout: "vvec3imm_s4", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x0b, pp: 1, w: 0, mnemonic: "vroundsd", layout: "vvec3imm_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0x98, pp: 1, w: 0, mnemonic: "vfmadd132ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x98, pp: 1, w: 1, mnemonic: "vfmadd132pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x99, pp: 1, w: 0, mnemonic: "vfmadd132ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0x99, pp: 1, w: 1, mnemonic: "vfmadd132sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xa8, pp: 1, w: 0, mnemonic: "vfmadd213ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xa8, pp: 1, w: 1, mnemonic: "vfmadd213pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xa9, pp: 1, w: 0, mnemonic: "vfmadd213ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xa9, pp: 1, w: 1, mnemonic: "vfmadd213sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xb8, pp: 1, w: 0, mnemonic: "vfmadd231ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xb8, pp: 1, w: 1, mnemonic: "vfmadd231pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xb9, pp: 1, w: 0, mnemonic: "vfmadd231ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xb9, pp: 1, w: 1, mnemonic: "vfmadd231sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0x9a, pp: 1, w: 0, mnemonic: "vfmsub132ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9a, pp: 1, w: 1, mnemonic: "vfmsub132pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9b, pp: 1, w: 0, mnemonic: "vfmsub132ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0x9b, pp: 1, w: 1, mnemonic: "vfmsub132sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xaa, pp: 1, w: 0, mnemonic: "vfmsub213ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xaa, pp: 1, w: 1, mnemonic: "vfmsub213pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xab, pp: 1, w: 0, mnemonic: "vfmsub213ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xab, pp: 1, w: 1, mnemonic: "vfmsub213sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xba, pp: 1, w: 0, mnemonic: "vfmsub231ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xba, pp: 1, w: 1, mnemonic: "vfmsub231pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbb, pp: 1, w: 0, mnemonic: "vfmsub231ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xbb, pp: 1, w: 1, mnemonic: "vfmsub231sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0x9c, pp: 1, w: 0, mnemonic: "vfnmadd132ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9c, pp: 1, w: 1, mnemonic: "vfnmadd132pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9d, pp: 1, w: 0, mnemonic: "vfnmadd132ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0x9d, pp: 1, w: 1, mnemonic: "vfnmadd132sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xac, pp: 1, w: 0, mnemonic: "vfnmadd213ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xac, pp: 1, w: 1, mnemonic: "vfnmadd213pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xad, pp: 1, w: 0, mnemonic: "vfnmadd213ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xad, pp: 1, w: 1, mnemonic: "vfnmadd213sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xbc, pp: 1, w: 0, mnemonic: "vfnmadd231ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbc, pp: 1, w: 1, mnemonic: "vfnmadd231pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbd, pp: 1, w: 0, mnemonic: "vfnmadd231ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xbd, pp: 1, w: 1, mnemonic: "vfnmadd231sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0x9e, pp: 1, w: 0, mnemonic: "vfnmsub132ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9e, pp: 1, w: 1, mnemonic: "vfnmsub132pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0x9f, pp: 1, w: 0, mnemonic: "vfnmsub132ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0x9f, pp: 1, w: 1, mnemonic: "vfnmsub132sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xae, pp: 1, w: 0, mnemonic: "vfnmsub213ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xae, pp: 1, w: 1, mnemonic: "vfnmsub213pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xaf, pp: 1, w: 0, mnemonic: "vfnmsub213ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xaf, pp: 1, w: 1, mnemonic: "vfnmsub213sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xbe, pp: 1, w: 0, mnemonic: "vfnmsub231ps", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbe, pp: 1, w: 1, mnemonic: "vfnmsub231pd", layout: "vec3", encoding: "vex", ll: 0 },
  { map: 2, opcode: 0xbf, pp: 1, w: 0, mnemonic: "vfnmsub231ss", layout: "vvec3_s4", encoding: "vex", ll: 1 },
  { map: 2, opcode: 0xbf, pp: 1, w: 1, mnemonic: "vfnmsub231sd", layout: "vvec3_s8", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x90, pp: 0, w: 1, mnemonic: "kmovq", layout: "vkmov_kk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x91, pp: 0, w: 1, mnemonic: "kmovq", layout: "vkmov_mk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x92, pp: 3, w: 1, mnemonic: "kmovq", layout: "vkmov_kr", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x93, pp: 3, w: 1, mnemonic: "kmovq", layout: "vkmov_rk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x90, pp: 1, w: 1, mnemonic: "kmovd", layout: "vkmov_kk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x91, pp: 1, w: 1, mnemonic: "kmovd", layout: "vkmov_mk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x92, pp: 3, w: 0, mnemonic: "kmovd", layout: "vkmov_kr", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x93, pp: 3, w: 0, mnemonic: "kmovd", layout: "vkmov_rk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x90, pp: 0, w: 0, mnemonic: "kmovw", layout: "vkmov_kk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x91, pp: 0, w: 0, mnemonic: "kmovw", layout: "vkmov_mk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x92, pp: 0, w: 0, mnemonic: "kmovw", layout: "vkmov_kr", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x93, pp: 0, w: 0, mnemonic: "kmovw", layout: "vkmov_rk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x90, pp: 1, w: 0, mnemonic: "kmovb", layout: "vkmov_kk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x91, pp: 1, w: 0, mnemonic: "kmovb", layout: "vkmov_mk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x92, pp: 1, w: 0, mnemonic: "kmovb", layout: "vkmov_kr", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x93, pp: 1, w: 0, mnemonic: "kmovb", layout: "vkmov_rk", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x98, pp: 0, w: 1, mnemonic: "kortestq", layout: "vkortest", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x98, pp: 1, w: 1, mnemonic: "kortestd", layout: "vkortest", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x98, pp: 0, w: 0, mnemonic: "kortestw", layout: "vkortest", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x98, pp: 1, w: 0, mnemonic: "kortestb", layout: "vkortest", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x45, pp: 0, w: 1, mnemonic: "korq", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x45, pp: 1, w: 1, mnemonic: "kord", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x45, pp: 0, w: 0, mnemonic: "korw", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x45, pp: 1, w: 0, mnemonic: "korb", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x41, pp: 0, w: 1, mnemonic: "kandq", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x41, pp: 1, w: 1, mnemonic: "kandd", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x41, pp: 0, w: 0, mnemonic: "kandw", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x41, pp: 1, w: 0, mnemonic: "kandb", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x42, pp: 0, w: 1, mnemonic: "kandnq", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x42, pp: 1, w: 1, mnemonic: "kandnd", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x42, pp: 0, w: 0, mnemonic: "kandnw", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x42, pp: 1, w: 0, mnemonic: "kandnb", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x46, pp: 0, w: 1, mnemonic: "kxnorq", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x46, pp: 1, w: 1, mnemonic: "kxnord", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x46, pp: 0, w: 0, mnemonic: "kxnorw", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x46, pp: 1, w: 0, mnemonic: "kxnorb", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x47, pp: 0, w: 1, mnemonic: "kxorq", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x47, pp: 1, w: 1, mnemonic: "kxord", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x47, pp: 0, w: 0, mnemonic: "kxorw", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x47, pp: 1, w: 0, mnemonic: "kxorb", layout: "vkbin", encoding: "vex", ll: 2 },
  { map: 1, opcode: 0x44, pp: 0, w: 1, mnemonic: "knotq", layout: "vkunary", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x44, pp: 1, w: 1, mnemonic: "knotd", layout: "vkunary", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x44, pp: 0, w: 0, mnemonic: "knotw", layout: "vkunary", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0x44, pp: 1, w: 0, mnemonic: "knotb", layout: "vkunary", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x33, pp: 1, w: 1, mnemonic: "kshiftlq", layout: "vkshift", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x31, pp: 1, w: 1, mnemonic: "kshiftrq", layout: "vkshift", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x33, pp: 1, w: 0, mnemonic: "kshiftld", layout: "vkshift", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x31, pp: 1, w: 0, mnemonic: "kshiftrd", layout: "vkshift", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x32, pp: 1, w: 1, mnemonic: "kshiftlw", layout: "vkshift", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x30, pp: 1, w: 1, mnemonic: "kshiftrw", layout: "vkshift", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x32, pp: 1, w: 0, mnemonic: "kshiftlb", layout: "vkshift", encoding: "vex", ll: 1 },
  { map: 3, opcode: 0x30, pp: 1, w: 0, mnemonic: "kshiftrb", layout: "vkshift", encoding: "vex", ll: 1 },
  { map: 1, opcode: 0xdb, pp: 1, w: 0, mnemonic: "vpandd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xdf, pp: 1, w: 0, mnemonic: "vpandnd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xeb, pp: 1, w: 0, mnemonic: "vpord", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xef, pp: 1, w: 0, mnemonic: "vpxord", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xdb, pp: 1, w: 1, mnemonic: "vpandq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xdf, pp: 1, w: 1, mnemonic: "vpandnq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xeb, pp: 1, w: 1, mnemonic: "vporq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xef, pp: 1, w: 1, mnemonic: "vpxorq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 3, opcode: 0x25, pp: 1, w: 0, mnemonic: "vpternlogd", layout: "vvec3imm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 3, opcode: 0x25, pp: 1, w: 1, mnemonic: "vpternlogq", layout: "vvec3imm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xfc, pp: 1, w: 0, mnemonic: "vpaddb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xfd, pp: 1, w: -1, mnemonic: "vpaddw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xfe, pp: 1, w: 0, mnemonic: "vpaddd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xd4, pp: 1, w: 1, mnemonic: "vpaddq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xf8, pp: 1, w: 0, mnemonic: "vpsubb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xf9, pp: 1, w: -1, mnemonic: "vpsubw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xfa, pp: 1, w: 0, mnemonic: "vpsubd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xfb, pp: 1, w: 1, mnemonic: "vpsubq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xec, pp: 1, w: -1, mnemonic: "vpaddsb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xed, pp: 1, w: -1, mnemonic: "vpaddsw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xdc, pp: 1, w: -1, mnemonic: "vpaddusb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xdd, pp: 1, w: -1, mnemonic: "vpaddusw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xe8, pp: 1, w: -1, mnemonic: "vpsubsb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xe9, pp: 1, w: -1, mnemonic: "vpsubsw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xd8, pp: 1, w: -1, mnemonic: "vpsubusb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xd9, pp: 1, w: -1, mnemonic: "vpsubusw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xda, pp: 1, w: 0, mnemonic: "vpminub", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3a, pp: 1, w: -1, mnemonic: "vpminuw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3b, pp: 1, w: 0, mnemonic: "vpminud", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x3b, pp: 1, w: 1, mnemonic: "vpminuq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x38, pp: 1, w: -1, mnemonic: "vpminsb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xea, pp: 1, w: -1, mnemonic: "vpminsw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x39, pp: 1, w: 0, mnemonic: "vpminsd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x39, pp: 1, w: 1, mnemonic: "vpminsq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xde, pp: 1, w: 0, mnemonic: "vpmaxub", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3e, pp: 1, w: -1, mnemonic: "vpmaxuw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3f, pp: 1, w: 0, mnemonic: "vpmaxud", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x3f, pp: 1, w: 1, mnemonic: "vpmaxuq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x3c, pp: 1, w: -1, mnemonic: "vpmaxsb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xee, pp: 1, w: -1, mnemonic: "vpmaxsw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x3d, pp: 1, w: 0, mnemonic: "vpmaxsd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x3d, pp: 1, w: 1, mnemonic: "vpmaxsq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x1c, pp: 1, w: -1, mnemonic: "vpabsb", layout: "vload", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x1d, pp: 1, w: -1, mnemonic: "vpabsw", layout: "vload", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x1e, pp: 1, w: 0, mnemonic: "vpabsd", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x1f, pp: 1, w: 1, mnemonic: "vpabsq", layout: "vload", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xd5, pp: 1, w: -1, mnemonic: "vpmullw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x40, pp: 1, w: 0, mnemonic: "vpmulld", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x40, pp: 1, w: 1, mnemonic: "vpmullq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xf4, pp: 1, w: 1, mnemonic: "vpmuludq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x28, pp: 1, w: 1, mnemonic: "vpmuldq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xf5, pp: 1, w: -1, mnemonic: "vpmaddwd", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x04, pp: 1, w: -1, mnemonic: "vpmaddubsw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xf6, pp: 1, w: -1, mnemonic: "vpsadbw", layout: "vec3", encoding: "evex", ll: 0, noMask: true },
  { map: 1, opcode: 0xe0, pp: 1, w: -1, mnemonic: "vpavgb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0xe3, pp: 1, w: -1, mnemonic: "vpavgw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x71, pp: 1, w: -1, mnemonic: "vpsrlw", layout: "vshiftimm_evex", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x72, pp: 1, w: -1, mnemonic: "vpsrld", layout: "vshiftimm_evex", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x73, pp: 1, w: -1, mnemonic: "vpsrldq", layout: "vshiftimm_evex", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x10, pp: 1, w: 1, mnemonic: "vpsrlvw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x11, pp: 1, w: 1, mnemonic: "vpsravw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x12, pp: 1, w: 1, mnemonic: "vpsllvw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x45, pp: 1, w: 0, mnemonic: "vpsrlvd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x45, pp: 1, w: 1, mnemonic: "vpsrlvq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x46, pp: 1, w: 0, mnemonic: "vpsravd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x46, pp: 1, w: 1, mnemonic: "vpsravq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x47, pp: 1, w: 0, mnemonic: "vpsllvd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x47, pp: 1, w: 1, mnemonic: "vpsllvq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x14, pp: 1, w: 0, mnemonic: "vprorvd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x14, pp: 1, w: 1, mnemonic: "vprorvq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x15, pp: 1, w: 0, mnemonic: "vprolvd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x15, pp: 1, w: 1, mnemonic: "vprolvq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x00, pp: 1, w: 0, mnemonic: "vpshufb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 1, w: 0, mnemonic: "vpshufd", layout: "vvec2imm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x70, pp: 3, w: -1, mnemonic: "vpshuflw", layout: "vvec2imm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x70, pp: 2, w: -1, mnemonic: "vpshufhw", layout: "vvec2imm", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x0f, pp: 1, w: -1, mnemonic: "vpalignr", layout: "vvec3imm", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x03, pp: 1, w: 0, mnemonic: "valignd", layout: "vvec3imm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 3, opcode: 0x03, pp: 1, w: 1, mnemonic: "valignq", layout: "vvec3imm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x66, pp: 1, w: 0, mnemonic: "vpblendmb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x66, pp: 1, w: 1, mnemonic: "vpblendmw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x64, pp: 1, w: 0, mnemonic: "vpblendmd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x64, pp: 1, w: 1, mnemonic: "vpblendmq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x65, pp: 1, w: 0, mnemonic: "vblendmps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x65, pp: 1, w: 1, mnemonic: "vblendmpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xc6, pp: 0, w: 0, mnemonic: "vshufps", layout: "vvec3imm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xc6, pp: 1, w: 1, mnemonic: "vshufpd", layout: "vvec3imm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x60, pp: 1, w: -1, mnemonic: "vpunpcklbw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x68, pp: 1, w: -1, mnemonic: "vpunpckhbw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x61, pp: 1, w: -1, mnemonic: "vpunpcklwd", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x69, pp: 1, w: -1, mnemonic: "vpunpckhwd", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x62, pp: 1, w: 0, mnemonic: "vpunpckldq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x6a, pp: 1, w: 0, mnemonic: "vpunpckhdq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x6c, pp: 1, w: 1, mnemonic: "vpunpcklqdq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x6d, pp: 1, w: 1, mnemonic: "vpunpckhqdq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x14, pp: 0, w: 0, mnemonic: "vunpcklps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x15, pp: 0, w: 0, mnemonic: "vunpckhps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x14, pp: 1, w: 1, mnemonic: "vunpcklpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x15, pp: 1, w: 1, mnemonic: "vunpckhpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x36, pp: 1, w: 0, mnemonic: "vpermd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4, minLl: 2 },
  { map: 2, opcode: 0x16, pp: 1, w: 0, mnemonic: "vpermps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4, minLl: 2 },
  { map: 2, opcode: 0x36, pp: 1, w: 1, mnemonic: "vpermq", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8, minLl: 2 },
  { map: 2, opcode: 0x16, pp: 1, w: 1, mnemonic: "vpermpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8, minLl: 2 },
  { map: 3, opcode: 0x00, pp: 1, w: 1, mnemonic: "vpermq", layout: "vvec2imm", encoding: "evex", ll: 0, bcstElem: 8, minLl: 2 },
  { map: 3, opcode: 0x01, pp: 1, w: 1, mnemonic: "vpermpd", layout: "vvec2imm", encoding: "evex", ll: 0, bcstElem: 8, minLl: 2 },
  { map: 2, opcode: 0x8d, pp: 1, w: 1, mnemonic: "vpermw", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x75, pp: 1, w: 1, mnemonic: "vpermi2w", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x76, pp: 1, w: 0, mnemonic: "vpermi2d", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x76, pp: 1, w: 1, mnemonic: "vpermi2q", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x77, pp: 1, w: 0, mnemonic: "vpermi2ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x77, pp: 1, w: 1, mnemonic: "vpermi2pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x7d, pp: 1, w: 1, mnemonic: "vpermt2w", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7e, pp: 1, w: 0, mnemonic: "vpermt2d", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x7e, pp: 1, w: 1, mnemonic: "vpermt2q", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x7f, pp: 1, w: 0, mnemonic: "vpermt2ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x7f, pp: 1, w: 1, mnemonic: "vpermt2pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x8d, pp: 1, w: 0, mnemonic: "vpermb", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x75, pp: 1, w: 0, mnemonic: "vpermi2b", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7d, pp: 1, w: 0, mnemonic: "vpermt2b", layout: "vec3", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x55, pp: 1, w: 0, mnemonic: "vpopcntd", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x55, pp: 1, w: 1, mnemonic: "vpopcntq", layout: "vload", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x54, pp: 1, w: 0, mnemonic: "vpopcntb", layout: "vload", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x54, pp: 1, w: 1, mnemonic: "vpopcntw", layout: "vload", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x8f, pp: 1, w: 0, mnemonic: "vpshufbitqmb", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x33, pp: 1, w: 0, mnemonic: "vpmovzxwd", layout: "vpmovzxwd", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x78, pp: 1, w: 0, mnemonic: "vpbroadcastb", layout: "vbcast8", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7a, pp: 1, w: 0, mnemonic: "vpbroadcastb", layout: "vbcast_gpr8", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x79, pp: 1, w: 0, mnemonic: "vpbroadcastw", layout: "vbcast16", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7b, pp: 1, w: 0, mnemonic: "vpbroadcastw", layout: "vbcast_gpr16", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7c, pp: 1, w: 0, mnemonic: "vpbroadcastd", layout: "vbcast_gpr32", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x7c, pp: 1, w: 1, mnemonic: "vpbroadcastq", layout: "vbcast_gpr64", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x58, pp: 1, w: 0, mnemonic: "vpbroadcastd", layout: "vbcast32", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x59, pp: 1, w: 1, mnemonic: "vpbroadcastq", layout: "vbcast64", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x18, pp: 1, w: 0, mnemonic: "vbroadcastss", layout: "vbcast32", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x19, pp: 1, w: 1, mnemonic: "vbroadcastsd", layout: "vbcast64", encoding: "evex", ll: 0, minLl: 2 },
  { map: 2, opcode: 0x5a, pp: 1, w: 0, mnemonic: "vbroadcasti32x4", layout: "vbcast128", encoding: "evex", ll: 0, minLl: 2 },
  { map: 2, opcode: 0x1a, pp: 1, w: 0, mnemonic: "vbroadcastf32x4", layout: "vbcast128", encoding: "evex", ll: 0, minLl: 2 },
  { map: 1, opcode: 0x6f, pp: 3, w: 0, mnemonic: "vmovdqu8", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 3, w: 0, mnemonic: "vmovdqu8", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 3, w: 1, mnemonic: "vmovdqu16", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 3, w: 1, mnemonic: "vmovdqu16", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 2, w: 0, mnemonic: "vmovdqu32", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 2, w: 0, mnemonic: "vmovdqu32", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 2, w: 1, mnemonic: "vmovdqu64", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 2, w: 1, mnemonic: "vmovdqu64", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 1, w: 0, mnemonic: "vmovdqa32", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 1, w: 0, mnemonic: "vmovdqa32", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x6f, pp: 1, w: 1, mnemonic: "vmovdqa64", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x7f, pp: 1, w: 1, mnemonic: "vmovdqa64", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x10, pp: 0, w: 0, mnemonic: "vmovups", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x11, pp: 0, w: 0, mnemonic: "vmovups", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x10, pp: 1, w: 1, mnemonic: "vmovupd", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x11, pp: 1, w: 1, mnemonic: "vmovupd", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x28, pp: 0, w: 0, mnemonic: "vmovaps", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x29, pp: 0, w: 0, mnemonic: "vmovaps", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x28, pp: 1, w: 1, mnemonic: "vmovapd", layout: "vload", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x29, pp: 1, w: 1, mnemonic: "vmovapd", layout: "vstore", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x8b, pp: 1, w: 0, mnemonic: "vpcompressd", layout: "vstore", encoding: "evex", ll: 0, tupleDisp: 4 },
  { map: 2, opcode: 0x8b, pp: 1, w: 1, mnemonic: "vpcompressq", layout: "vstore", encoding: "evex", ll: 0, tupleDisp: 8 },
  { map: 2, opcode: 0x89, pp: 1, w: 0, mnemonic: "vpexpandd", layout: "vload", encoding: "evex", ll: 0, tupleDisp: 4 },
  { map: 2, opcode: 0x89, pp: 1, w: 1, mnemonic: "vpexpandq", layout: "vload", encoding: "evex", ll: 0, tupleDisp: 8 },
  { map: 2, opcode: 0x8a, pp: 1, w: 0, mnemonic: "vcompressps", layout: "vstore", encoding: "evex", ll: 0, tupleDisp: 4 },
  { map: 2, opcode: 0x8a, pp: 1, w: 1, mnemonic: "vcompresspd", layout: "vstore", encoding: "evex", ll: 0, tupleDisp: 8 },
  { map: 2, opcode: 0x88, pp: 1, w: 0, mnemonic: "vexpandps", layout: "vload", encoding: "evex", ll: 0, tupleDisp: 4 },
  { map: 2, opcode: 0x88, pp: 1, w: 1, mnemonic: "vexpandpd", layout: "vload", encoding: "evex", ll: 0, tupleDisp: 8 },
  { map: 1, opcode: 0x74, pp: 1, w: 0, mnemonic: "vpcmpeqb", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x75, pp: 1, w: -1, mnemonic: "vpcmpeqw", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x76, pp: 1, w: 0, mnemonic: "vpcmpeqd", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x29, pp: 1, w: 1, mnemonic: "vpcmpeqq", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x64, pp: 1, w: 0, mnemonic: "vpcmpgtb", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x65, pp: 1, w: -1, mnemonic: "vpcmpgtw", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x66, pp: 1, w: 0, mnemonic: "vpcmpgtd", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x37, pp: 1, w: 1, mnemonic: "vpcmpgtq", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x26, pp: 1, w: 0, mnemonic: "vptestmb", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x26, pp: 1, w: 1, mnemonic: "vptestmw", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x26, pp: 2, w: 0, mnemonic: "vptestnmb", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x26, pp: 2, w: 1, mnemonic: "vptestnmw", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x27, pp: 1, w: 0, mnemonic: "vptestmd", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x27, pp: 1, w: 1, mnemonic: "vptestmq", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x27, pp: 2, w: 0, mnemonic: "vptestnmd", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x27, pp: 2, w: 1, mnemonic: "vptestnmq", layout: "vcmp_to_mask_noimm", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 3, opcode: 0x3f, pp: 1, w: 0, mnemonic: "vpcmpb", layout: "vcmp_to_mask", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x3e, pp: 1, w: 0, mnemonic: "vpcmpub", layout: "vcmp_to_mask", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x3f, pp: 1, w: 1, mnemonic: "vpcmpw", layout: "vcmp_to_mask", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x3e, pp: 1, w: 1, mnemonic: "vpcmpuw", layout: "vcmp_to_mask", encoding: "evex", ll: 0 },
  { map: 3, opcode: 0x1f, pp: 1, w: 0, mnemonic: "vpcmpd", layout: "vcmp_to_mask", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 3, opcode: 0x1e, pp: 1, w: 0, mnemonic: "vpcmpud", layout: "vcmp_to_mask", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 3, opcode: 0x1f, pp: 1, w: 1, mnemonic: "vpcmpq", layout: "vcmp_to_mask", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 3, opcode: 0x1e, pp: 1, w: 1, mnemonic: "vpcmpuq", layout: "vcmp_to_mask", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0xc2, pp: 0, w: 0, mnemonic: "vcmpps", layout: "vcmp_to_mask", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0xc2, pp: 1, w: 1, mnemonic: "vcmppd", layout: "vcmp_to_mask", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x29, pp: 2, w: 0, mnemonic: "vpmovb2m", layout: "vmov_to_mask", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x29, pp: 2, w: 1, mnemonic: "vpmovw2m", layout: "vmov_to_mask", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x39, pp: 2, w: 0, mnemonic: "vpmovd2m", layout: "vmov_to_mask", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x39, pp: 2, w: 1, mnemonic: "vpmovq2m", layout: "vmov_to_mask", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x90, pp: 1, w: 0, mnemonic: "vpgatherdd", layout: "vgather_dd", encoding: "evex", ll: 0 },
  { map: 2, opcode: 0x50, pp: 1, w: 0, mnemonic: "vpdpbusd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x13, pp: 1, w: 0, mnemonic: "vcvtph2ps", layout: "vpmovzxwd", encoding: "evex", ll: 0 },
  { map: 1, opcode: 0x5b, pp: 0, w: 0, mnemonic: "vcvtdq2ps", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5b, pp: 1, w: 0, mnemonic: "vcvtps2dq", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5b, pp: 2, w: 0, mnemonic: "vcvttps2dq", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x7a, pp: 3, w: 0, mnemonic: "vcvtudq2ps", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x79, pp: 0, w: 0, mnemonic: "vcvtps2udq", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x78, pp: 0, w: 0, mnemonic: "vcvttps2udq", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x54, pp: 0, w: 0, mnemonic: "vandps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x54, pp: 1, w: 1, mnemonic: "vandpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x55, pp: 0, w: 0, mnemonic: "vandnps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x55, pp: 1, w: 1, mnemonic: "vandnpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x56, pp: 0, w: 0, mnemonic: "vorps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x56, pp: 1, w: 1, mnemonic: "vorpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x57, pp: 0, w: 0, mnemonic: "vxorps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x57, pp: 1, w: 1, mnemonic: "vxorpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x58, pp: 0, w: 0, mnemonic: "vaddps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x58, pp: 1, w: 1, mnemonic: "vaddpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x5c, pp: 0, w: 0, mnemonic: "vsubps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5c, pp: 1, w: 1, mnemonic: "vsubpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x59, pp: 0, w: 0, mnemonic: "vmulps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x59, pp: 1, w: 1, mnemonic: "vmulpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x5e, pp: 0, w: 0, mnemonic: "vdivps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5e, pp: 1, w: 1, mnemonic: "vdivpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x5d, pp: 0, w: 0, mnemonic: "vminps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5d, pp: 1, w: 1, mnemonic: "vminpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x5f, pp: 0, w: 0, mnemonic: "vmaxps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x5f, pp: 1, w: 1, mnemonic: "vmaxpd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 1, opcode: 0x51, pp: 0, w: 0, mnemonic: "vsqrtps", layout: "vload", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 1, opcode: 0x51, pp: 1, w: 1, mnemonic: "vsqrtpd", layout: "vload", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x98, pp: 1, w: 0, mnemonic: "vfmadd132ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x98, pp: 1, w: 1, mnemonic: "vfmadd132pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xa8, pp: 1, w: 0, mnemonic: "vfmadd213ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xa8, pp: 1, w: 1, mnemonic: "vfmadd213pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xb8, pp: 1, w: 0, mnemonic: "vfmadd231ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xb8, pp: 1, w: 1, mnemonic: "vfmadd231pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x9a, pp: 1, w: 0, mnemonic: "vfmsub132ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x9a, pp: 1, w: 1, mnemonic: "vfmsub132pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xaa, pp: 1, w: 0, mnemonic: "vfmsub213ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xaa, pp: 1, w: 1, mnemonic: "vfmsub213pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xba, pp: 1, w: 0, mnemonic: "vfmsub231ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xba, pp: 1, w: 1, mnemonic: "vfmsub231pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x9c, pp: 1, w: 0, mnemonic: "vfnmadd132ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x9c, pp: 1, w: 1, mnemonic: "vfnmadd132pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xac, pp: 1, w: 0, mnemonic: "vfnmadd213ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xac, pp: 1, w: 1, mnemonic: "vfnmadd213pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xbc, pp: 1, w: 0, mnemonic: "vfnmadd231ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xbc, pp: 1, w: 1, mnemonic: "vfnmadd231pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0x9e, pp: 1, w: 0, mnemonic: "vfnmsub132ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0x9e, pp: 1, w: 1, mnemonic: "vfnmsub132pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xae, pp: 1, w: 0, mnemonic: "vfnmsub213ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xae, pp: 1, w: 1, mnemonic: "vfnmsub213pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
  { map: 2, opcode: 0xbe, pp: 1, w: 0, mnemonic: "vfnmsub231ps", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 4 },
  { map: 2, opcode: 0xbe, pp: 1, w: 1, mnemonic: "vfnmsub231pd", layout: "vec3", encoding: "evex", ll: 0, bcstElem: 8 },
];

/** The 0F 38 three-byte map: SSSE3, SSE4.1, and SSE4.2 (`crc32` under `F2`, packed ops under `66`). */
function decodeThreeByteOracle(cur: Cursor, offset: number, rex: Rex): InsnOrFailure {
  if (!need(cur, 1)) {
    return fail(cur, offset, "truncated three-byte opcode");
  }
  const at3 = cur.pos;
  const op3 = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  if (rex.f2 && !rex.f3 && (op3 === 0xf0 || op3 === 0xf1)) {
    if (op3 === 0xf0 && rex.op16) {
      return fail(cur, offset, "66 prefix is not valid on crc32 r, r/m8");
    }
    if (rex.op16 && rex.w) {
      return fail(cur, offset, "a 66 prefix combined with REX.W is redundant");
    }
    const dstBytes = rex.w ? 8 : 4;
    const srcBytes = op3 === 0xf0 ? 1 : rex.w ? 8 : rex.op16 ? 2 : 4;
    const eff = effective(cur, rex, srcBytes);
    if (eff.ok === false) return eff;
    const reg = nameOf((((cur.bytes[at3 + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0), dstBytes, rex.present);
    return finish(cur, offset, "crc32", reg + "," + eff.value.text);
  }
  if (op3 === 0xf6 && !rex.f2 && ((rex.op16 && !rex.f3) || (rex.f3 && !rex.op16))) {
    const adxShape: OraclePrefixShape = {
      modrm: true,
      regIsReg: true,
      opcodeReg: false,
      canWiden: true,
      byteReg: false,
      byteRm: false,
      byteOpcodeReg: false,
      allow66Override: false,
    };
    const adxRex: Rex = { ...rex, op16: false };
    const pfxErr = validateScalar66AndRex(cur.bytes, offset, at3, at3 + 1, adxRex, adxShape, false);
    if (pfxErr !== null) return fail(cur, offset, pfxErr);
    const gprBytes = rex.w ? 8 : 4;
    const eff = effective(cur, rex, gprBytes);
    if (eff.ok === false) return eff;
    const reg = nameOf((((cur.bytes[at3 + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0), gprBytes, rex.present);
    return finish(cur, offset, rex.op16 ? "adcx" : "adox", reg + "," + eff.value.text);
  }
  if (rex.op16 && !rex.f2 && !rex.f3 && !rex.w) {
    let entry: SseEntry | null = null;
    if (op3 === 0x00) entry = sseEntry("pshufb", "xmm,xm", 16);
    else if (op3 === 0x01) entry = sseEntry("phaddw", "xmm,xm", 16);
    else if (op3 === 0x02) entry = sseEntry("phaddd", "xmm,xm", 16);
    else if (op3 === 0x04) entry = sseEntry("pmaddubsw", "xmm,xm", 16);
    else if (op3 === 0x05) entry = sseEntry("phsubw", "xmm,xm", 16);
    else if (op3 === 0x06) entry = sseEntry("phsubd", "xmm,xm", 16);
    else if (op3 === 0x08) entry = sseEntry("psignb", "xmm,xm", 16);
    else if (op3 === 0x09) entry = sseEntry("psignw", "xmm,xm", 16);
    else if (op3 === 0x0a) entry = sseEntry("psignd", "xmm,xm", 16);
    else if (op3 === 0x0b) entry = sseEntry("pmulhrsw", "xmm,xm", 16);
    else if (op3 === 0x10) entry = sseEntry("pblendvb", "xmm,xm", 16);
    else if (op3 === 0x17) entry = sseEntry("ptest", "xmm,xm", 16);
    else if (op3 === 0x1c) entry = sseEntry("pabsb", "xmm,xm", 16);
    else if (op3 === 0x1d) entry = sseEntry("pabsw", "xmm,xm", 16);
    else if (op3 === 0x1e) entry = sseEntry("pabsd", "xmm,xm", 16);
    else if (op3 === 0x20) entry = sseEntry("pmovsxbw", "xmm,xm", 8);
    else if (op3 === 0x21) entry = sseEntry("pmovsxbd", "xmm,xm", 4);
    else if (op3 === 0x22) entry = sseEntry("pmovsxbq", "xmm,xm", 2);
    else if (op3 === 0x23) entry = sseEntry("pmovsxwd", "xmm,xm", 8);
    else if (op3 === 0x24) entry = sseEntry("pmovsxwq", "xmm,xm", 4);
    else if (op3 === 0x25) entry = sseEntry("pmovsxdq", "xmm,xm", 8);
    else if (op3 === 0x29) entry = sseEntry("pcmpeqq", "xmm,xm", 16);
    else if (op3 === 0x2b) entry = sseEntry("packusdw", "xmm,xm", 16);
    else if (op3 === 0x30) entry = sseEntry("pmovzxbw", "xmm,xm", 8);
    else if (op3 === 0x31) entry = sseEntry("pmovzxbd", "xmm,xm", 4);
    else if (op3 === 0x32) entry = sseEntry("pmovzxbq", "xmm,xm", 2);
    else if (op3 === 0x33) entry = sseEntry("pmovzxwd", "xmm,xm", 8);
    else if (op3 === 0x34) entry = sseEntry("pmovzxwq", "xmm,xm", 4);
    else if (op3 === 0x35) entry = sseEntry("pmovzxdq", "xmm,xm", 8);
    else if (op3 === 0x37) entry = sseEntry("pcmpgtq", "xmm,xm", 16);
    else if (op3 === 0x38) entry = sseEntry("pminsb", "xmm,xm", 16);
    else if (op3 === 0x39) entry = sseEntry("pminsd", "xmm,xm", 16);
    else if (op3 === 0x3a) entry = sseEntry("pminuw", "xmm,xm", 16);
    else if (op3 === 0x3b) entry = sseEntry("pminud", "xmm,xm", 16);
    else if (op3 === 0x3c) entry = sseEntry("pmaxsb", "xmm,xm", 16);
    else if (op3 === 0x3d) entry = sseEntry("pmaxsd", "xmm,xm", 16);
    else if (op3 === 0x3e) entry = sseEntry("pmaxuw", "xmm,xm", 16);
    else if (op3 === 0x3f) entry = sseEntry("pmaxud", "xmm,xm", 16);
    else if (op3 === 0x40) entry = sseEntry("pmulld", "xmm,xm", 16);
    else if (op3 === 0x41) entry = sseEntry("phminposuw", "xmm,xm", 16);
    else if (op3 === 0xdb) entry = sseEntry("aesimc", "xmm,xm", 16);
    else if (op3 === 0xdc) entry = sseEntry("aesenc", "xmm,xm", 16);
    else if (op3 === 0xdd) entry = sseEntry("aesenclast", "xmm,xm", 16);
    else if (op3 === 0xde) entry = sseEntry("aesdec", "xmm,xm", 16);
    else if (op3 === 0xdf) entry = sseEntry("aesdeclast", "xmm,xm", 16);
    if (entry !== null) {
      return decodeSseOracle(cur, offset, rex, at3, op3, entry);
    }
  }
  if (!rex.op16 && !rex.f2 && !rex.f3 && !rex.w) {
    let entry: SseEntry | null = null;
    if (op3 === 0xc8) entry = sseEntry("sha1nexte", "xmm,xm", 16);
    else if (op3 === 0xc9) entry = sseEntry("sha1msg1", "xmm,xm", 16);
    else if (op3 === 0xca) entry = sseEntry("sha1msg2", "xmm,xm", 16);
    else if (op3 === 0xcb) entry = sseEntry("sha256rnds2", "xmm,xm", 16);
    else if (op3 === 0xcc) entry = sseEntry("sha256msg1", "xmm,xm", 16);
    else if (op3 === 0xcd) entry = sseEntry("sha256msg2", "xmm,xm", 16);
    if (entry !== null) {
      return decodeSseOracle(cur, offset, rex, at3, op3, entry);
    }
  }
  return fail(cur, offset, "three-byte opcode 0f 38 " + op3.toString(16) + " is not a form this decoder knows");
}

/** The 0F 3A three-byte map: SSSE3 `palignr`, SSE4.1 `round*`/`pblendw`/`pextr*`/`pinsr*`, PCLMULQDQ, AES-NI `aeskeygenassist`, and SHA-NI `sha1rnds4`. */
function decodeThreeByte3AOracle(cur: Cursor, offset: number, rex: Rex): InsnOrFailure {
  if (!need(cur, 1)) {
    return fail(cur, offset, "truncated three-byte opcode");
  }
  const at3 = cur.pos;
  const op3 = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  if (rex.op16 && !rex.f2 && !rex.f3) {
    if (op3 === 0x16) {
      return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry(rex.w ? "pextrq" : "pextrd", "gp,xmm,i", rex.w ? 8 : 4));
    }
    if (op3 === 0x22) {
      return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry(rex.w ? "pinsrq" : "pinsrd", "xmm,gp,i", rex.w ? 8 : 4));
    }
    if (!rex.w) {
      if (op3 === 0x08) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("roundps", "xmm,xm,i", 16));
      if (op3 === 0x09) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("roundpd", "xmm,xm,i", 16));
      if (op3 === 0x0a) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("roundss", "xmm,xm,i", 4));
      if (op3 === 0x0b) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("roundsd", "xmm,xm,i", 8));
      if (op3 === 0x0e) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("pblendw", "xmm,xm,i", 16));
      if (op3 === 0x0f) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("palignr", "xmm,xm,i", 16));
      if (op3 === 0x14) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("pextrb", "gp8,xmm,i", 1));
      if (op3 === 0x15) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("pextrw", "m16,xmm,i", 2));
      if (op3 === 0x20) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("pinsrb", "xmm,gp8,i", 1));
      if (op3 === 0x44) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("pclmulqdq", "xmm,xm,i", 16));
      if (op3 === 0xdf) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("aeskeygenassist", "xmm,xm,i", 16));
    }
  }
  if (!rex.op16 && !rex.f2 && !rex.f3 && !rex.w) {
    if (op3 === 0xcc) return decodeSseOracle(cur, offset, rex, at3, op3, sseEntry("sha1rnds4", "xmm,xm,i", 16));
  }
  return fail(cur, offset, "three-byte opcode 0f 3a " + op3.toString(16) + " is not a form this decoder knows");
}

function decodeVectorOracle(
  cur: Cursor,
  offset: number,
  lead: number,
  segPrefix?: "fs" | "gs",
): InsnOrFailure {
  const st: VecRead = {
    map: 1,
    pp: 0,
    w: false,
    ll: 1,
    vvvv: 0,
    r: false,
    x: false,
    b: false,
    r2: false,
    evex: false,
    aaa: 0,
    zeroing: false,
    broadcast: false,
  };
  if (lead === 0xc5) {
    if (!need(cur, 1)) return fail(cur, offset, "truncated VEX2 prefix");
    const p1 = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    st.map = 1;
    st.pp = p1 & 3;
    st.w = false;
    st.ll = ((p1 >> 2) & 1) !== 0 ? 2 : 1;
    st.vvvv = ~(p1 >> 3) & 0xf;
    st.r = ((p1 >> 7) & 1) === 0;
  } else if (lead === 0xc4) {
    if (!need(cur, 2)) return fail(cur, offset, "truncated VEX3 prefix");
    const p0 = cur.bytes[cur.pos] as number;
    const p1 = cur.bytes[cur.pos + 1] as number;
    cur.pos += 2;
    st.map = p0 & 0x1f;
    if (st.map !== 1 && st.map !== 2 && st.map !== 3) {
      return fail(cur, offset, "VEX opcode map " + String(st.map) + " is not a map this decoder knows");
    }
    st.pp = p1 & 3;
    st.w = ((p1 >> 7) & 1) !== 0;
    st.ll = ((p1 >> 2) & 1) !== 0 ? 2 : 1;
    st.vvvv = ~(p1 >> 3) & 0xf;
    st.r = ((p0 >> 7) & 1) === 0;
    st.x = ((p0 >> 6) & 1) === 0;
    st.b = ((p0 >> 5) & 1) === 0;
  } else {
    if (!need(cur, 3)) return fail(cur, offset, "truncated EVEX prefix");
    const p0 = cur.bytes[cur.pos] as number;
    const p1 = cur.bytes[cur.pos + 1] as number;
    const p2 = cur.bytes[cur.pos + 2] as number;
    cur.pos += 3;
    if (((p0 >> 2) & 3) !== 0) return fail(cur, offset, "the reserved EVEX P0 bits are not clear");
    if (((p1 >> 2) & 1) !== 1) return fail(cur, offset, "the reserved EVEX P1 bit is not set");
    st.map = p0 & 3;
    if (st.map === 0) return fail(cur, offset, "EVEX opcode map 0 is not a map this decoder knows");
    const llField = (p2 >> 5) & 3;
    if (llField === 3) return fail(cur, offset, "the EVEX rounding vector length is not a form this decoder knows");
    const broadcast = ((p2 >> 4) & 1) !== 0;
    const aaa = p2 & 7;
    const zeroing = ((p2 >> 7) & 1) !== 0;
    if (zeroing && aaa === 0) return fail(cur, offset, "EVEX zeroing masking with k0 is architecturally undefined");
    const r2 = ((p0 >> 4) & 1) === 0;
    const v2 = ((p2 >> 3) & 1) === 0;
    st.evex = true;
    st.pp = p1 & 3;
    st.w = ((p1 >> 7) & 1) !== 0;
    st.ll = llField === 2 ? 4 : llField === 1 ? 2 : 1;
    st.vvvv = (~(p1 >> 3) & 0xf) | (v2 ? 16 : 0);
    st.r = ((p0 >> 7) & 1) === 0;
    st.x = ((p0 >> 6) & 1) === 0;
    st.b = ((p0 >> 5) & 1) === 0;
    st.r2 = r2;
    st.aaa = aaa;
    st.zeroing = zeroing;
    st.broadcast = broadcast;
  }

  if (!need(cur, 1)) return fail(cur, offset, "truncated vector opcode");
  const opcode = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  let form: VecFormO | null = null;
  for (const candidate of VECTOR_FORMS_O) {
    if (candidate.map !== st.map || candidate.opcode !== opcode || candidate.pp !== st.pp) continue;
    if (candidate.w === 0 && st.w) continue;
    if (candidate.w === 1 && !st.w) continue;
    if (candidate.encoding === "vex" && st.evex) continue;
    if (candidate.encoding === "evex" && !st.evex) continue;
    if (candidate.ll !== 0 && candidate.ll !== st.ll) continue;
    if (candidate.minLl !== undefined && st.ll < candidate.minLl) continue;
    form = candidate;
    break;
  }
  if (form === null) {
    return fail(
      cur,
      offset,
      "the " + (st.evex ? "EVEX" : "VEX") + " encoding of map " + String(st.map) + " opcode " + opcode.toString(16) + " is not a form this decoder knows",
    );
  }

  const p = vecRex(st);
  if (segPrefix !== undefined) p.segPrefix = segPrefix;
  const memSize = vecBytes(st.ll);
  const layout = form.layout;
  const modrmAt = cur.pos;

  if (st.evex && form.noMask === true && (st.aaa !== 0 || st.zeroing)) {
    return fail(cur, offset, "a masked " + form.mnemonic + " is architecturally undefined");
  }
  const layoutMayBroadcastO =
    layout === "vec3" ||
    layout === "vvec2imm" ||
    layout === "vvec3imm" ||
    layout === "vshiftimm_evex" ||
    layout === "vload" ||
    layout === "vcmp_to_mask" ||
    layout === "vcmp_to_mask_noimm";
  if (st.evex && st.broadcast && !layoutMayBroadcastO) {
    return fail(cur, offset, form.mnemonic + " does not support EVEX broadcast");
  }

  const evexHighRm = st.evex && st.x;
  const evexRegIdx = (reg: number): number => reg | (st.evex && st.r2 ? 16 : 0);
  const maskSuf = (): string =>
    st.evex && st.aaa !== 0 ? "{" + (RK[st.aaa] as string) + "}" + (st.zeroing ? "{z}" : "") : "";
  const resolveMemO = (
    opLabel: string,
    bcstElem: 4 | 8 | undefined,
    defaultTuple: number,
  ): { ok: true; size: number; dispScale: number; bcstSuf: string } | OracleDecodeFailure => {
    if (st.evex && st.broadcast) {
      if (bcstElem === undefined) {
        return fail(cur, offset, opLabel + " does not support EVEX broadcast");
      }
      if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
      if (((cur.bytes[cur.pos] as number) >> 6) === 3) {
        return fail(cur, offset, "EVEX broadcast on " + opLabel + " requires a memory operand");
      }
      const lanes = (st.ll * 16) / bcstElem;
      return { ok: true, size: bcstElem, dispScale: bcstElem, bcstSuf: "{1to" + String(lanes) + "}" };
    }
    return { ok: true, size: memSize, dispScale: st.evex ? defaultTuple : 1, bcstSuf: "" };
  };

  if (layout === "vzero") {
    if (st.vvvv !== 0 || st.pp !== 0) return fail(cur, offset, form.mnemonic + " carries no sources");
    return finish(cur, offset, form.mnemonic, "");
  }

  if (layout === "vec3") {
    const ms = resolveMemO(form.mnemonic, form.bcstElem, form.tupleDisp !== undefined ? form.tupleDisp : memSize);
    if (ms.ok === false) return ms;
    const eff = effective(cur, p, ms.size, true, st.ll, evexHighRm, ms.dispScale);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(evexRegIdx(((modrm >> 3) & 7) | (p.r ? 8 : 0)), st.ll);
    const dstText = dst + maskSuf();
    const src1 = vecName(st.vvvv, st.ll);
    return finish(cur, offset, form.mnemonic, dstText + "," + src1 + "," + eff.value.text + ms.bcstSuf);
  }

  if (layout === "vvec3_cnt128") {
    const eff = effective(cur, p, 16, true, 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), st.ll);
    const src1 = vecName(st.vvvv, st.ll);
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text);
  }

  if (layout === "vvec2imm") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const ms = resolveMemO(form.mnemonic, form.bcstElem, form.tupleDisp !== undefined ? form.tupleDisp : memSize);
    if (ms.ok === false) return ms;
    const eff = effective(cur, p, ms.size, true, st.ll, evexHighRm, ms.dispScale);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(evexRegIdx(((modrm >> 3) & 7) | (p.r ? 8 : 0)), st.ll) + maskSuf();
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, form.mnemonic, dst + "," + eff.value.text + ms.bcstSuf + "," + hexNum(imm));
  }

  if (layout === "vvec3imm") {
    const ms = resolveMemO(form.mnemonic, form.bcstElem, form.tupleDisp !== undefined ? form.tupleDisp : memSize);
    if (ms.ok === false) return ms;
    const eff = effective(cur, p, ms.size, true, st.ll, evexHighRm, ms.dispScale);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(evexRegIdx(((modrm >> 3) & 7) | (p.r ? 8 : 0)), st.ll) + maskSuf();
    const src1 = vecName(st.vvvv, st.ll);
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text + ms.bcstSuf + "," + hexNum(imm));
  }

  if (layout === "vinsert128") {
    const eff = effective(cur, p, 16, true, 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), 2);
    const src1 = vecName(st.vvvv, 2);
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text + "," + hexNum(imm));
  }

  if (layout === "vvptest") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const eff = effective(cur, p, memSize, true, st.ll);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const src1 = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), st.ll);
    return finish(cur, offset, form.mnemonic, src1 + "," + eff.value.text);
  }

  if (layout === "vshiftimm" || layout === "vshiftimm_d" || layout === "vshiftimm_vex" || layout === "vshiftimm_evex") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const modrm = cur.bytes[cur.pos] as number;
    const group = (modrm >> 3) & 7;
    let shiftName = form.mnemonic;
    let shiftBcstElem: 4 | 8 | undefined = undefined;
    let shiftAllowsMask = true;
    if (layout === "vshiftimm_evex") {
      if (form.opcode === 0x71) {
        if (group === 2) shiftName = "vpsrlw";
        else if (group === 4) shiftName = "vpsraw";
        else if (group === 6) shiftName = "vpsllw";
        else return fail(cur, offset, "group-12 /" + String(group) + " is not a form this decoder knows");
      } else if (form.opcode === 0x72) {
        if (!st.w) {
          shiftBcstElem = 4;
          if (group === 0) shiftName = "vprord";
          else if (group === 1) shiftName = "vprold";
          else if (group === 2) shiftName = "vpsrld";
          else if (group === 4) shiftName = "vpsrad";
          else if (group === 6) shiftName = "vpslld";
          else return fail(cur, offset, "group-13 /" + String(group) + " is not a form this decoder knows");
        } else {
          shiftBcstElem = 8;
          if (group === 0) shiftName = "vprorq";
          else if (group === 1) shiftName = "vprolq";
          else if (group === 4) shiftName = "vpsraq";
          else return fail(cur, offset, "group-13 /" + String(group) + " with EVEX.W=1 is not a form this decoder knows");
        }
      } else {
        if (group === 3) {
          shiftName = "vpsrldq";
          shiftAllowsMask = false;
        } else if (group === 7) {
          shiftName = "vpslldq";
          shiftAllowsMask = false;
        } else if (group === 2 && st.w) {
          shiftName = "vpsrlq";
          shiftBcstElem = 8;
        } else if (group === 6 && st.w) {
          shiftName = "vpsllq";
          shiftBcstElem = 8;
        } else {
          return fail(cur, offset, "group-14 /" + String(group) + " is not a form this decoder knows");
        }
      }
      if (!shiftAllowsMask && (st.aaa !== 0 || st.zeroing)) {
        return fail(cur, offset, "a masked " + shiftName + " is architecturally undefined");
      }
    } else if (layout === "vshiftimm_vex") {
      if (form.opcode === 0x71) {
        if (group === 2) shiftName = "vpsrlw";
        else if (group === 4) shiftName = "vpsraw";
        else if (group === 6) shiftName = "vpsllw";
        else return fail(cur, offset, "group-12 /" + String(group) + " is not a form this decoder knows");
      } else if (form.opcode === 0x72) {
        if (group === 2) shiftName = "vpsrld";
        else if (group === 4) shiftName = "vpsrad";
        else if (group === 6) shiftName = "vpslld";
        else return fail(cur, offset, "group-13 /" + String(group) + " is not a form this decoder knows");
      } else {
        if (group === 2) shiftName = "vpsrlq";
        else if (group === 3) shiftName = "vpsrldq";
        else if (group === 6) shiftName = "vpsllq";
        else if (group === 7) shiftName = "vpslldq";
        else return fail(cur, offset, "group-14 /" + String(group) + " is not a form this decoder knows");
      }
    } else if (layout === "vshiftimm_d") {
      if (group === 2) shiftName = "vpsrld";
      else if (group === 6) shiftName = "vpslld";
      else return fail(cur, offset, "group-13 /" + String(group) + " is not a form this decoder knows");
    } else {
      const digit = form.mnemonic === "vpsrlw" ? 2 : 3;
      if (group !== digit) return fail(cur, offset, "group-12 /" + String(group) + " is not a form this decoder knows");
    }
    if (!st.evex && (modrm >> 6) !== 3) {
      return fail(cur, offset, shiftName + " by an immediate requires a register source");
    }
    const ms = resolveMemO(shiftName, shiftBcstElem, memSize);
    if (ms.ok === false) return ms;
    const eff = effective(cur, p, ms.size, true, st.ll, evexHighRm, ms.dispScale);
    if (eff.ok === false) return eff;
    const dst = vecName(st.vvvv, st.ll) + maskSuf();
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, shiftName, dst + "," + eff.value.text + ms.bcstSuf + "," + hexNum(imm));
  }

  if (
    layout === "vvec2" ||
    layout === "vvec2_widen" ||
    layout === "vvec2_widen4" ||
    layout === "vvec2_widen8" ||
    layout === "vvec2_narrow" ||
    layout === "vvec2_ddup"
  ) {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const isWiden = layout === "vvec2_widen" || layout === "vvec2_widen4" || layout === "vvec2_widen8";
    const dstLl = layout === "vvec2_narrow" ? 1 : st.ll;
    const srcLl = isWiden ? 1 : st.ll;
    const srcMem =
      layout === "vvec2_widen"
        ? st.ll === 2
          ? 16
          : 8
        : layout === "vvec2_widen4"
          ? st.ll === 2
            ? 8
            : 4
          : layout === "vvec2_widen8"
            ? st.ll === 2
              ? 4
              : 2
            : layout === "vvec2_ddup" && st.ll === 1
              ? 8
              : memSize;
    const eff = effective(cur, p, srcMem, true, srcLl);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), dstLl);
    return finish(cur, offset, form.mnemonic, dst + "," + eff.value.text);
  }

  if (layout === "vcvtps2ph") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const dstMem = st.ll === 2 ? 16 : 8;
    const eff = effective(cur, p, dstMem, true, 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const src = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), st.ll);
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, form.mnemonic, eff.value.text + "," + src + "," + hexNum(imm));
  }

  if (layout === "vvec3_s4" || layout === "vvec3_s8") {
    const sBytes = layout === "vvec3_s4" ? 4 : 8;
    const eff = effective(cur, p, sBytes, true, 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), 1);
    const src1 = vecName(st.vvvv, 1);
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text);
  }

  if (layout === "vvec3imm_s4" || layout === "vvec3imm_s8") {
    const sBytes = layout === "vvec3imm_s4" ? 4 : 8;
    const eff = effective(cur, p, sBytes, true, 1);
    if (eff.ok === false) return eff;
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), 1);
    const src1 = vecName(st.vvvv, 1);
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text + "," + hexNum(imm));
  }

  if (
    layout === "vmov_scalar_load4" ||
    layout === "vmov_scalar_load8" ||
    layout === "vmov_scalar_store4" ||
    layout === "vmov_scalar_store8"
  ) {
    const store = layout === "vmov_scalar_store4" || layout === "vmov_scalar_store8";
    const sBytes = layout === "vmov_scalar_load4" || layout === "vmov_scalar_store4" ? 4 : 8;
    const eff = effective(cur, p, sBytes, true, 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const reg = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), 1);
    if ((modrm >> 6) !== 3) {
      if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " memory form carries no third operand");
      return finish(cur, offset, form.mnemonic, store ? eff.value.text + "," + reg : reg + "," + eff.value.text);
    }
    const src1 = vecName(st.vvvv, 1);
    return finish(
      cur,
      offset,
      form.mnemonic,
      store ? eff.value.text + "," + src1 + "," + reg : reg + "," + src1 + "," + eff.value.text,
    );
  }

  if (layout === "vmovq_load" || layout === "vmovq_store") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const store = layout === "vmovq_store";
    const eff = effective(cur, p, 8, true, 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const reg = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), 1);
    return finish(cur, offset, form.mnemonic, store ? eff.value.text + "," + reg : reg + "," + eff.value.text);
  }

  if (layout === "vcomi4" || layout === "vcomi8") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const sBytes = layout === "vcomi4" ? 4 : 8;
    const eff = effective(cur, p, sBytes, true, 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const reg = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), 1);
    return finish(cur, offset, form.mnemonic, reg + "," + eff.value.text);
  }

  if (layout === "vcvt_si2fp") {
    const gSize = st.w ? 8 : 4;
    const eff = effective(cur, p, gSize);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(((modrm >> 3) & 7) | (p.r ? 8 : 0), 1);
    const src1 = vecName(st.vvvv, 1);
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text);
  }

  if (layout === "vcvt_fp2si4" || layout === "vcvt_fp2si8") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const gSize = st.w ? 8 : 4;
    const sBytes = layout === "vcvt_fp2si4" ? 4 : 8;
    const eff = effective(cur, p, sBytes, true, 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = nameOf(((modrm >> 3) & 7) | (p.r ? 8 : 0), gSize, true);
    return finish(cur, offset, form.mnemonic, dst + "," + eff.value.text);
  }

  if (layout === "vbmi_mulx") {
    const gSize = st.w ? 8 : 4;
    const eff = effective(cur, p, gSize);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dstHi = nameOf(((modrm >> 3) & 7) | (p.r ? 8 : 0), gSize, true);
    const dstLo = nameOf(st.vvvv, gSize, true);
    return finish(cur, offset, form.mnemonic, dstHi + "," + dstLo + "," + eff.value.text);
  }

  if (layout === "vbmi_rorx") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third register operand");
    const gSize = st.w ? 8 : 4;
    const eff = effective(cur, p, gSize);
    if (eff.ok === false) return eff;
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    const modrm = cur.bytes[modrmAt] as number;
    const dst = nameOf(((modrm >> 3) & 7) | (p.r ? 8 : 0), gSize, true);
    return finish(cur, offset, form.mnemonic, dst + "," + eff.value.text + "," + hexNum(imm));
  }

  if (layout === "vpmovzxwd") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const srcLen = st.ll === 4 ? 2 : 1;
    const srcBytes = st.ll === 4 ? 32 : st.ll === 2 ? 16 : 8;
    const eff = effective(cur, p, srcBytes, true, srcLen, evexHighRm, st.evex ? srcBytes : 1);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    const dst = vecName(evexRegIdx(((modrm >> 3) & 7) | (p.r ? 8 : 0)), st.ll) + maskSuf();
    return finish(cur, offset, form.mnemonic, dst + "," + eff.value.text);
  }

  if (layout === "vload" || layout === "vstore") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const defaultTuple = form.tupleDisp !== undefined ? form.tupleDisp : memSize;
    const ms =
      layout === "vstore"
        ? { ok: true as const, size: memSize, dispScale: st.evex ? defaultTuple : 1, bcstSuf: "" }
        : resolveMemO(form.mnemonic, form.bcstElem, defaultTuple);
    if (ms.ok === false) return ms;
    const eff = effective(cur, p, ms.size, true, st.ll, evexHighRm, ms.dispScale);
    if (eff.ok === false) return eff;
    const modrm = cur.bytes[modrmAt] as number;
    if (layout === "vstore" && (modrm >> 6) !== 3 && st.evex && st.zeroing) {
      return fail(cur, offset, "a zero-masked memory store " + form.mnemonic + " is architecturally undefined");
    }
    const reg = vecName(evexRegIdx(((modrm >> 3) & 7) | (p.r ? 8 : 0)), st.ll);
    if (layout === "vload") {
      return finish(cur, offset, form.mnemonic, reg + maskSuf() + "," + eff.value.text + ms.bcstSuf);
    }
    return finish(cur, offset, form.mnemonic, eff.value.text + maskSuf() + "," + reg);
  }

  if (layout === "vgprfromvec") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) !== 3) return fail(cur, offset, form.mnemonic + " requires a register source");
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const eff = effective(cur, p, memSize, true, st.ll);
    if (eff.ok === false) return eff;
    const gpr = nameOf((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0), 4, false);
    return finish(cur, offset, form.mnemonic, gpr + "," + eff.value.text);
  }

  if (layout === "vvectogpr" || layout === "vgprdstvecsrc") {
    const toVector = layout === "vvectogpr";
    const gprBytes = st.w ? 8 : 4;
    if (st.vvvv !== 0 || st.ll !== 1) {
      return fail(cur, offset, form.mnemonic + " carries one source and a 128-bit vector register");
    }
    const eff = effective(cur, p, gprBytes, false);
    if (eff.ok === false) return eff;
    const reg = RXMM[(((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0)] as string;
    return finish(cur, offset, form.mnemonic, toVector ? reg + "," + eff.value.text : eff.value.text + "," + reg);
  }

  if (layout === "vbcast8" || layout === "vbcast16" || layout === "vbcast32" || layout === "vbcast64") {
    const elemBytes = layout === "vbcast8" ? 1 : layout === "vbcast16" ? 2 : layout === "vbcast32" ? 4 : 8;
    const eff = effective(cur, p, elemBytes, true, 1, evexHighRm, st.evex ? elemBytes : 1);
    if (eff.ok === false) return eff;
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const reg = vecName(evexRegIdx((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0)), st.ll) + maskSuf();
    return finish(cur, offset, form.mnemonic, reg + "," + eff.value.text);
  }

  if (layout === "vbcast_gpr8" || layout === "vbcast_gpr16" || layout === "vbcast_gpr32" || layout === "vbcast_gpr64") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) !== 3) return fail(cur, offset, form.mnemonic + " requires a register source");
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const gprBytes = layout === "vbcast_gpr64" ? 8 : 4;
    const eff = effective(cur, p, gprBytes, false);
    if (eff.ok === false) return eff;
    const reg = vecName(evexRegIdx((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0)), st.ll) + maskSuf();
    return finish(cur, offset, form.mnemonic, reg + "," + eff.value.text);
  }

  if (layout === "vbcast128") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) === 3) return fail(cur, offset, form.mnemonic + " requires a memory source");
    if (st.vvvv !== 0 || (st.evex && st.ll === 1)) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const eff = effective(cur, p, 16, false, 1, false, st.evex ? 16 : 1);
    if (eff.ok === false) return eff;
    const reg = vecName(evexRegIdx((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0)), st.ll) + maskSuf();
    return finish(cur, offset, form.mnemonic, reg + "," + eff.value.text);
  }

  if (layout === "vvpextr_gpr") {
    const gprBytes = st.w ? 8 : 4;
    const eff = effective(cur, p, gprBytes, false, 0);
    if (eff.ok === false) return eff;
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const src = vecName((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0), 1);
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, offset, "truncated imm8");
    return finish(cur, offset, form.mnemonic, eff.value.text + "," + src + "," + hexNum(imm));
  }

  if (layout === "vvpinsr_gpr") {
    const gprBytes = st.w ? 8 : 4;
    const eff = effective(cur, p, gprBytes, false, 0);
    if (eff.ok === false) return eff;
    const dst = vecName((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0), 1);
    const src1 = vecName(st.vvvv, 1);
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, offset, "truncated imm8");
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text + "," + hexNum(imm));
  }

  if (layout === "vvec4_is4") {
    const memSize = st.ll === 2 ? 32 : 16;
    const eff = effective(cur, p, memSize, true, st.ll);
    if (eff.ok === false) return eff;
    const dst = vecName((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0), st.ll);
    const src1 = vecName(st.vvvv, st.ll);
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, offset, "truncated is4 byte");
    const ctrl = vecName((imm >> 4) & 0xf, st.ll);
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text + "," + ctrl);
  }

  if (layout === "vextract") {
    const eff = effective(cur, p, 16, true, 1);
    if (eff.ok === false) return eff;
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    const src = vecName((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0), 2);
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, form.mnemonic, eff.value.text + "," + src + "," + hexNum(imm));
  }

  if (layout === "vbmi") {
    const gprBytes = st.w ? 8 : 4;
    const eff = effective(cur, p, gprBytes, false);
    if (eff.ok === false) return eff;
    const dst = nameOf((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0), gprBytes, false);
    const index = nameOf(st.vvvv, gprBytes, false);
    return finish(cur, offset, form.mnemonic, dst + "," + eff.value.text + "," + index);
  }

  if (layout === "vbmi_andn") {
    const gprBytes = st.w ? 8 : 4;
    const eff = effective(cur, p, gprBytes, false);
    if (eff.ok === false) return eff;
    const dst = nameOf((((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0), gprBytes, false);
    const src1 = nameOf(st.vvvv, gprBytes, false);
    return finish(cur, offset, form.mnemonic, dst + "," + src1 + "," + eff.value.text);
  }

  if (layout === "vbmi_unary") {
    const gprBytes = st.w ? 8 : 4;
    const eff = effective(cur, p, gprBytes, false);
    if (eff.ok === false) return eff;
    const group = ((cur.bytes[modrmAt] as number) >> 3) & 7;
    let bmiName = "";
    if (group === 1) bmiName = "blsr";
    else if (group === 2) bmiName = "blsmsk";
    else if (group === 3) bmiName = "blsi";
    else return fail(cur, offset, "BMI group /" + String(group) + " is not a form this decoder knows");
    const dst = nameOf(st.vvvv, gprBytes, false);
    return finish(cur, offset, bmiName, dst + "," + eff.value.text);
  }

  if (layout === "vgather_dd") {
    if (!st.evex || st.aaa === 0) return fail(cur, offset, form.mnemonic + " requires a non-zero mask register");
    if (st.zeroing) return fail(cur, offset, "a zero-masked " + form.mnemonic + " is architecturally undefined");
    if ((st.vvvv & 0xf) !== 0) return fail(cur, offset, form.mnemonic + " carries no vvvv operand");
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const modrm = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    const mod = modrm >> 6;
    if (mod === 3 || (modrm & 7) !== 4) return fail(cur, offset, form.mnemonic + " requires a VSIB memory operand");
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated VSIB byte");
    const sib = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    const scale = 1 << (sib >> 6);
    const indexIdx = ((sib >> 3) & 7) | (st.x ? 8 : 0) | ((st.vvvv & 16) !== 0 ? 16 : 0);
    const baseLow = sib & 7;
    let base: string | null = null;
    let disp = 0;
    if (baseLow === 5 && mod === 0) {
      const v = little(cur, 4, true);
      if (v === null) return fail(cur, cur.pos, "truncated disp32");
      disp = v;
    } else {
      base = R64[baseLow | (st.b ? 8 : 0)] as string;
    }
    if (mod === 1) {
      const v = little(cur, 1, true);
      if (v === null) return fail(cur, cur.pos, "truncated disp8");
      disp = v * 4;
    } else if (mod === 2) {
      const v = little(cur, 4, true);
      if (v === null) return fail(cur, cur.pos, "truncated disp32");
      disp = v;
    }
    const dstIdx = evexRegIdx(((modrm >> 3) & 7) | (st.r ? 8 : 0));
    if (dstIdx === indexIdx) return fail(cur, offset, form.mnemonic + " destination and VSIB index must differ");
    const dst = vecName(dstIdx, st.ll);
    const indexVec = vecName(indexIdx, st.ll);
    const mask = RK[st.aaa] as string;
    let mem = base !== null ? base + "+" + indexVec + "*" + String(scale) : indexVec + "*" + String(scale);
    if (disp !== 0) mem += (disp < 0 ? "" : "+") + hexNum(disp);
    return finish(cur, offset, form.mnemonic, dst + "{" + mask + "},dword ptr [" + mem + "]");
  }

  if (layout === "vkmov_mk") {
    if (st.ll !== 1 || st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " requires a 128-bit vector length and no third operand");
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const modrm = cur.bytes[cur.pos] as number;
    if ((modrm >> 6) === 3) return fail(cur, offset, form.mnemonic + " store requires a memory destination");
    const memBytesO = form.mnemonic === "kmovq" ? 8 : form.mnemonic === "kmovd" ? 4 : form.mnemonic === "kmovw" ? 2 : 1;
    const eff = effective(cur, p, memBytesO, false);
    if (eff.ok === false) return eff;
    const regIndex = ((modrm >> 3) & 7) | (p.r ? 8 : 0);
    if (regIndex > 7) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
    return finish(cur, offset, form.mnemonic, eff.value.text + "," + (RK[regIndex & 7] as string));
  }

  if (layout === "vkmov_kk" || layout === "vkmov_kr" || layout === "vkmov_rk" || layout === "vkortest") {
    if (st.ll !== 1 || st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " requires a 128-bit vector length and no third operand");
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const modrm = cur.bytes[cur.pos] as number;
    const needsRegister = layout !== "vkmov_kk";
    if (needsRegister && (modrm >> 6) !== 3) return fail(cur, offset, form.mnemonic + " requires a register operand");
    const gprBytes = st.w && form.mnemonic === "kmovq" ? 8 : 4;
    const memBytesO = form.mnemonic === "kmovq" ? 8 : form.mnemonic === "kmovd" ? 4 : form.mnemonic === "kmovw" ? 2 : 1;
    const eff = effective(cur, p, layout === "vkmov_kk" ? memBytesO : gprBytes, false);
    if (eff.ok === false) return eff;
    const regIndex = ((modrm >> 3) & 7) | (p.r ? 8 : 0);
    if (layout !== "vkmov_rk" && regIndex > 7) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
    const dstMask = RK[regIndex & 7] as string;
    const rmIndex = (modrm & 7) | (p.b ? 8 : 0);
    if (layout === "vkmov_kk") {
      if ((modrm >> 6) === 3) {
        if (rmIndex > 7) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
        return finish(cur, offset, form.mnemonic, dstMask + "," + (RK[rmIndex] as string));
      }
      return finish(cur, offset, form.mnemonic, dstMask + "," + eff.value.text);
    }
    if (layout === "vkmov_kr") {
      return finish(cur, offset, form.mnemonic, dstMask + "," + eff.value.text);
    }
    if (layout === "vkmov_rk") {
      if ((modrm >> 6) !== 3) return fail(cur, offset, form.mnemonic + " requires a register operand");
      if (rmIndex > 7) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
      const gpr = nameOf(regIndex, gprBytes, false);
      return finish(cur, offset, form.mnemonic, gpr + "," + (RK[rmIndex] as string));
    }
    if (rmIndex > 7) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
    return finish(cur, offset, form.mnemonic, dstMask + "," + (RK[rmIndex] as string));
  }

  if (layout === "vkbin" || layout === "vkunary" || layout === "vkshift") {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const modrm = cur.bytes[cur.pos] as number;
    if ((modrm >> 6) !== 3) return fail(cur, offset, form.mnemonic + " requires register mask operands");
    cur.pos += 1;
    const regIndex = ((modrm >> 3) & 7) | (p.r ? 8 : 0);
    const rmIndex = (modrm & 7) | (p.b ? 8 : 0);
    if (regIndex > 7 || rmIndex > 7) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
    const dst = RK[regIndex] as string;
    const src2 = RK[rmIndex] as string;
    if (layout === "vkbin") {
      if (st.vvvv > 7) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
      return finish(cur, offset, form.mnemonic, dst + "," + (RK[st.vvvv] as string) + "," + src2);
    }
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    if (layout === "vkshift") {
      const imm = readImm(cur, 1, false);
      if (imm === null) return fail(cur, cur.pos, "truncated imm8");
      return finish(cur, offset, form.mnemonic, dst + "," + src2 + "," + hexNum(imm));
    }
    return finish(cur, offset, form.mnemonic, dst + "," + src2);
  }

  if (layout === "vcmp_to_mask" || layout === "vcmp_to_mask_noimm") {
    if (st.zeroing) return fail(cur, offset, "a zero-masked " + form.mnemonic + " is architecturally undefined");
    const ms = resolveMemO(form.mnemonic, form.bcstElem, form.tupleDisp !== undefined ? form.tupleDisp : memSize);
    if (ms.ok === false) return ms;
    const eff = effective(cur, p, ms.size, true, st.ll, evexHighRm, ms.dispScale);
    if (eff.ok === false) return eff;
    const regIndex = (((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0);
    if (regIndex > 7 || st.r2) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
    const src1 = vecName(st.vvvv, st.ll);
    const dstText = st.aaa !== 0 ? (RK[regIndex] as string) + "{" + (RK[st.aaa] as string) + "}" : (RK[regIndex] as string);
    if (layout === "vcmp_to_mask") {
      const imm = readImm(cur, 1, false);
      if (imm === null) return fail(cur, cur.pos, "truncated imm8");
      return finish(cur, offset, form.mnemonic, dstText + "," + src1 + "," + eff.value.text + ms.bcstSuf + "," + hexNum(imm));
    }
    return finish(cur, offset, form.mnemonic, dstText + "," + src1 + "," + eff.value.text + ms.bcstSuf);
  }

  if (layout === "vmov_to_mask") {
    if (st.vvvv !== 0) return fail(cur, offset, form.mnemonic + " carries no third operand");
    if (st.aaa !== 0 || st.zeroing) return fail(cur, offset, "a masked " + form.mnemonic + " is not a form this decoder knows");
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if (((cur.bytes[cur.pos] as number) >> 6) !== 3) return fail(cur, offset, form.mnemonic + " requires a register source");
    const eff = effective(cur, p, memSize, true, st.ll, evexHighRm);
    if (eff.ok === false) return eff;
    const regIndex = (((cur.bytes[modrmAt] as number) >> 3) & 7) | (p.r ? 8 : 0);
    if (regIndex > 7 || st.r2) return fail(cur, offset, form.mnemonic + " names a mask register from k0 to k7");
    return finish(cur, offset, form.mnemonic, (RK[regIndex] as string) + "," + eff.value.text);
  }

  return fail(cur, offset, "the " + form.mnemonic + " layout is not implemented");
}

function decodeTwoByteForm(cur: Cursor, offset: number, rex: Rex): InsnOrFailure {
  if (!need(cur, 1)) {
    return fail(cur, offset, "truncated two-byte opcode");
  }
  const at = cur.pos;
  const op2 = cur.bytes[cur.pos] as number;
  cur.pos += 1;

  if (rex.f2) {
    if (rex.lock) {
      return fail(cur, offset, "lock prefix is not allowed on f2 0f forms");
    }
    if (op2 === 0x38) {
      return decodeThreeByteOracle(cur, offset, rex);
    }
    if (rex.op16) {
      return fail(cur, offset, "66 prefix is not allowed on f2 0f forms");
    }
    const sse = SSE_F2.get(op2);
    if (sse !== undefined) {
      return decodeSseOracle(cur, offset, rex, at, op2, sse);
    }
    return fail(cur, offset, "two-byte opcode f2 0f " + op2.toString(16) + " is not a form this decoder knows");
  }
  if (rex.f3) {
    if (rex.lock) {
      return fail(cur, offset, "lock prefix is not allowed on f3 0f forms");
    }
    if (op2 === 0x38) {
      return decodeThreeByteOracle(cur, offset, rex);
    }
    if (op2 === 0x1e) {
      if (rex.op16 || rex.present || rex.lock) {
        return fail(cur, offset, "endbr64 is encoded as f3 0f 1e fa only");
      }
      if (!need(cur, 1)) {
        return fail(cur, offset, "truncated endbr64 encoding");
      }
      if ((cur.bytes[cur.pos] as number) !== 0xfa) {
        return fail(cur, offset, "two-byte opcode f3 0f 1e is only allowed as endbr64 (f3 0f 1e fa)");
      }
      cur.pos += 1;
      return finish(cur, offset, "endbr64", "");
    }
    if (op2 === 0xb8 || op2 === 0xbc || op2 === 0xbd) {
      const f3Shape = twoByteScalarPrefixShape(op2, true);
      if (f3Shape !== null) {
        const pfxErr = validateScalar66AndRex(cur.bytes, offset, at, at + 1, rex, f3Shape, false);
        if (pfxErr !== null) return fail(cur, offset, pfxErr);
      }
      const bSize = widthBytes(rex);
      const eff = effective(cur, rex, bSize);
      if (eff.ok === false) return eff;
      const reg = nameOf((((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0), bSize, rex.present);
      const mn = op2 === 0xb8 ? "popcnt" : op2 === 0xbc ? "tzcnt" : "lzcnt";
      return finish(cur, offset, mn, reg + "," + eff.value.text);
    }
    const sse = SSE_F3.get(op2);
    if (sse !== undefined) {
      return decodeSseOracle(cur, offset, rex, at, op2, sse);
    }
    return fail(cur, offset, "two-byte opcode f3 0f " + op2.toString(16) + " is not a form this decoder knows");
  }
  if (rex.op16) {
    const sse = SSE_66.get(op2);
    if (sse !== undefined) {
      if (rex.lock) return fail(cur, offset, "lock prefix is not allowed on SSE instructions");
      return decodeSseOracle(cur, offset, rex, at, op2, sse);
    }
  } else {
    const sse = SSE_NONE.get(op2);
    if (sse !== undefined) {
      if (rex.lock) return fail(cur, offset, "lock prefix is not allowed on SSE instructions");
      return decodeSseOracle(cur, offset, rex, at, op2, sse);
    }
  }

  if (op2 !== 0x38 && op2 !== 0x3a) {
    const peekModrm2 = at + 1 < cur.bytes.length ? (cur.bytes[at + 1] as number) : -1;
    if (rex.lock && !isTwoByteLockable(op2, peekModrm2)) {
      return fail(cur, offset, "two-byte opcode 0f " + op2.toString(16) + " cannot carry a lock prefix here");
    }
    const shape2 = twoByteScalarPrefixShape(op2, false);
    if (shape2 !== null) {
      const pfxErr = validateScalar66AndRex(cur.bytes, offset, at, at + 1, rex, shape2, false);
      if (pfxErr !== null) return fail(cur, offset, pfxErr);
    }
  } else if (rex.lock) {
    return fail(cur, offset, "lock prefix is not allowed on three-byte opcodes");
  }

  const size = widthBytes(rex);

  if (op2 === 0x1f) {
    const eff = effective(cur, rex, size);
    if (eff.ok === false) return eff;
    const group = ((cur.bytes[at + 1] as number) >> 3) & 7;
    if (group !== 0) {
      return fail(cur, offset, "two-byte opcode 0f 1f /" + String(group) + " is not a form this decoder knows");
    }
    if (cur.pos - offset > 15) {
      return fail(cur, offset, "instruction exceeds 15-byte x86-64 limit");
    }
    return finish(cur, offset, "nop", "");
  }

  // syscall is a two-byte, operand-free form. The leaf profile refuses it, because a
  // leaf never issues a raw system call, but the catalog's audited syscall routines do.
  if (op2 === 0x05) {
    return finish(cur, offset, "syscall", "");
  }
  if (op2 === 0x38) {
    return decodeThreeByteOracle(cur, offset, rex);
  }
  if (op2 === 0x3a) {
    return decodeThreeByte3AOracle(cur, offset, rex);
  }
  if (op2 === 0xa2) {
    return finish(cur, offset, "cpuid", "");
  }
  if (op2 === 0xae) {
    if (rex.op16 || rex.f2 || rex.f3 || rex.present || rex.lock) {
      return fail(cur, offset, "memory fence takes no prefix");
    }
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated fence encoding");
    const modrm = cur.bytes[cur.pos] as number;
    let fenceName = "";
    if (modrm === 0xe8) fenceName = "lfence";
    else if (modrm === 0xf0) fenceName = "mfence";
    else if (modrm === 0xf8) fenceName = "sfence";
    else return fail(cur, offset, "two-byte opcode 0f ae " + modrm.toString(16) + " is not a form this decoder knows");
    cur.pos += 1;
    return finish(cur, offset, fenceName, "");
  }
  if (op2 === 0x01) {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    if ((cur.bytes[cur.pos] as number) !== 0xd0) {
      return fail(cur, offset, "group-7 /0 is not a form this decoder knows");
    }
    cur.pos += 1;
    return finish(cur, offset, "xgetbv", "");
  }
  if (op2 >= 0xc8 && op2 <= 0xcf) {
    if (rex.op16) {
      return fail(cur, offset, "bswap has no 16-bit form");
    }
    const reg = nameOf((op2 & 7) | (rex.b ? 8 : 0), rex.w ? 8 : 4, rex.present);
    return finish(cur, offset, "bswap", reg);
  }
  if (op2 === 0xbc || op2 === 0xbd) {
    const eff = effective(cur, rex, size);
    if (eff.ok === false) return eff;
    const reg = nameOf(((cur.bytes[at + 1] as number) >> 3) & 7 | (rex.r ? 8 : 0), size, rex.present);
    return finish(cur, offset, op2 === 0xbc ? "bsf" : "bsr", reg + "," + eff.value.text);
  }
  if (op2 === 0xa4 || op2 === 0xa5 || op2 === 0xac || op2 === 0xad) {
    const isRight = op2 === 0xac || op2 === 0xad;
    const isImm = op2 === 0xa4 || op2 === 0xac;
    const eff = effective(cur, rex, size);
    if (eff.ok === false) return eff;
    const reg = nameOf((((cur.bytes[at + 1] as number) >> 3) & 7) | (rex.r ? 8 : 0), size, rex.present);
    if (isImm) {
      const imm = readImm(cur, 1, false);
      if (imm === null) return fail(cur, cur.pos, "truncated imm8");
      return finish(cur, offset, isRight ? "shrd" : "shld", eff.value.text + "," + reg + "," + hexNum(imm));
    }
    return finish(cur, offset, isRight ? "shrd" : "shld", eff.value.text + "," + reg + ",cl");
  }
  if (op2 === 0xa3 || op2 === 0xab || op2 === 0xb3 || op2 === 0xbb) {
    const name = op2 === 0xa3 ? "bt" : op2 === 0xab ? "bts" : op2 === 0xb3 ? "btr" : "btc";
    const eff = effective(cur, rex, size);
    if (eff.ok === false) return eff;
    const reg = nameOf(((cur.bytes[at + 1] as number) >> 3) & 7 | (rex.r ? 8 : 0), size, rex.present);
    return finish(cur, offset, name, eff.value.text + "," + reg);
  }
  if (op2 === 0xba) {
    if (!need(cur, 1)) return fail(cur, cur.pos, "truncated ModRM byte");
    const group = ((cur.bytes[cur.pos] as number) >> 3) & 7;
    const name = group === 4 ? "bt" : group === 5 ? "bts" : group === 6 ? "btr" : group === 7 ? "btc" : "";
    if (name === "") {
      return fail(cur, offset, "group-8 /" + String(group) + " is not a form this decoder knows");
    }
    const eff = effective(cur, rex, size);
    if (eff.ok === false) return eff;
    const imm = readImm(cur, 1, false);
    if (imm === null) return fail(cur, cur.pos, "truncated imm8");
    return finish(cur, offset, name, eff.value.text + "," + hexNum(imm));
  }
  if (op2 === 0xb0 || op2 === 0xb1 || op2 === 0xc0 || op2 === 0xc1) {
    const byteOp = op2 === 0xb0 || op2 === 0xc0;
    const opSize = byteOp ? 1 : size;
    const eff = effective(cur, rex, opSize);
    if (eff.ok === false) return eff;
    const reg = nameOf(((cur.bytes[at + 1] as number) >> 3) & 7 | (rex.r ? 8 : 0), opSize, rex.present);
    const name = op2 === 0xb0 || op2 === 0xb1 ? "cmpxchg" : "xadd";
    return finish(cur, offset, name, eff.value.text + "," + reg);
  }
  if (op2 === 0xc7) {
    if (!rex.w) {
      return fail(cur, offset, "two-byte opcode 0f c7 without REX.W is not a form this decoder knows");
    }
    if (!need(cur, 1)) {
      return fail(cur, cur.pos, "truncated ModRM byte");
    }
    const modrm = cur.bytes[cur.pos] as number;
    const group = (modrm >> 3) & 7;
    if (group !== 1) {
      return fail(cur, offset, "two-byte opcode 0f c7 /" + String(group) + " is not a form this decoder knows");
    }
    if ((modrm >> 6) === 3) {
      return fail(cur, offset, "cmpxchg16b requires a memory operand");
    }
    const eff = effective(cur, rex, 16);
    if (eff.ok === false) return eff;
    return finish(cur, offset, "cmpxchg16b", eff.value.text);
  }
  if (op2 >= 0x40 && op2 <= 0x4f) {
    const eff = effective(cur, rex, size);
    if (eff.ok === false) return eff;
    const dest = nameOf(((cur.bytes[at + 1] as number) >> 3) & 7 | (rex.r ? 8 : 0), size, rex.present);
    return finish(cur, offset, cmovName(op2 & 0xf), dest + "," + eff.value.text);
  }
  if (op2 >= 0x80 && op2 <= 0x8f) {
    const rel = readImm(cur, 4, true);
    if (rel === null) return fail(cur, cur.pos, "truncated rel32");
    return finish(cur, offset, conditionName(op2 & 0xf), hexNum(cur.pos + rel));
  }
  if (op2 >= 0x90 && op2 <= 0x9f) {
    const eff = effective(cur, rex, 1);
    if (eff.ok === false) return eff;
    return finish(cur, offset, setccName(op2 & 0xf), eff.value.text);
  }
  if (op2 === 0xaf) {
    const eff = effective(cur, rex, size);
    if (eff.ok === false) return eff;
    const reg = nameOf(((cur.bytes[at + 1] as number) >> 3) & 7 | (rex.r ? 8 : 0), size, rex.present);
    return finish(cur, offset, "imul", reg + "," + eff.value.text);
  }
  if (op2 === 0xb6 || op2 === 0xb7 || op2 === 0xbe || op2 === 0xbf) {
    const sourceSize = op2 === 0xb6 || op2 === 0xbe ? 1 : 2;
    const eff = effective(cur, rex, sourceSize);
    if (eff.ok === false) return eff;
    const reg = nameOf(((cur.bytes[at + 1] as number) >> 3) & 7 | (rex.r ? 8 : 0), size, rex.present);
    const mnemonic = op2 === 0xb6 || op2 === 0xb7 ? "movzx" : "movsx";
    return finish(cur, offset, mnemonic, reg + "," + eff.value.text);
  }
  return fail(
    cur,
    offset,
    "two-byte opcode 0f " + op2.toString(16) + " is not a form this decoder knows",
  );
}

function finish(cur: Cursor, offset: number, mnemonic: string, operands: string): InsnOrFailure {
  const length = cur.pos - offset;
  if (length > 15) {
    return fail(cur, offset, "instruction exceeds 15-byte x86-64 limit");
  }
  return {
    ok: true,
    insn: {
      offset,
      length,
      bytesHex: sliceHex(cur.bytes, offset, offset + length),
      mnemonic,
      operands,
    },
  };
}

type OraclePrefixShape = {
  readonly modrm: boolean;
  readonly regIsReg: boolean;
  readonly opcodeReg: boolean;
  readonly canWiden: boolean;
  readonly byteReg: boolean;
  readonly byteRm: boolean;
  readonly byteOpcodeReg: boolean;
  readonly allow66Override: boolean;
};

function oneBytePrefixShape(op: number, rexB: boolean, modrm: number): OraclePrefixShape | null {
  const group = modrm >= 0 ? (modrm >> 3) & 7 : -1;
  if (op <= 0x3d && (op & 7) <= 5) {
    const f = op & 7;
    if (f === 0 || f === 2) {
      return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: false, byteReg: true, byteRm: true, byteOpcodeReg: false, allow66Override: false };
    }
    if (f === 1 || f === 3) {
      return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
    }
    if (f === 4) {
      return { modrm: false, regIsReg: false, opcodeReg: false, canWiden: false, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
    }
    return { modrm: false, regIsReg: false, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  if (op >= 0x50 && op <= 0x5f) {
    return { modrm: false, regIsReg: false, opcodeReg: true, canWiden: false, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op === 0x63) {
    return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op === 0x68 || op === 0x6a || (op >= 0x70 && op <= 0x7f) || op === 0x9c || op === 0x9d || op === 0xc3 || op === 0xc9 || op === 0xe8 || op === 0xe9 || op === 0xeb || op === 0xf5 || op === 0xf8 || op === 0xf9 || op === 0xfc || op === 0xfd) {
    return { modrm: false, regIsReg: false, opcodeReg: false, canWiden: false, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op === 0x69 || op === 0x6b || op === 0x85 || op === 0x87 || op === 0x89 || op === 0x8b || op === 0x8d) {
    return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  if (op === 0x80 || op === 0xc0 || op === 0xc6 || op === 0xd0 || op === 0xd2 || op === 0xf6 || op === 0xfe) {
    return { modrm: true, regIsReg: false, opcodeReg: false, canWiden: false, byteReg: false, byteRm: true, byteOpcodeReg: false, allow66Override: false };
  }
  if (op === 0x81 || op === 0x83 || op === 0xc1 || op === 0xc7 || op === 0xd1 || op === 0xd3 || op === 0xf7) {
    return { modrm: true, regIsReg: false, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  if (op === 0x84 || op === 0x86 || op === 0x88 || op === 0x8a) {
    return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: false, byteReg: true, byteRm: true, byteOpcodeReg: false, allow66Override: false };
  }
  if (op === 0x8f) {
    return { modrm: true, regIsReg: false, opcodeReg: false, canWiden: false, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op === 0x90) {
    return rexB
      ? { modrm: false, regIsReg: false, opcodeReg: true, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true }
      : { modrm: false, regIsReg: false, opcodeReg: false, canWiden: false, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op >= 0x91 && op <= 0x97) {
    return { modrm: false, regIsReg: false, opcodeReg: true, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  if (op === 0x98 || op === 0x99 || op === 0xa5 || op === 0xa7 || op === 0xa9 || op === 0xab || op === 0xad || op === 0xaf) {
    return { modrm: false, regIsReg: false, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  if (op === 0xa4 || op === 0xa6 || op === 0xa8 || op === 0xaa || op === 0xac || op === 0xae) {
    return { modrm: false, regIsReg: false, opcodeReg: false, canWiden: false, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op >= 0xb0 && op <= 0xb7) {
    return { modrm: false, regIsReg: false, opcodeReg: true, canWiden: false, byteReg: false, byteRm: false, byteOpcodeReg: true, allow66Override: false };
  }
  if (op >= 0xb8 && op <= 0xbf) {
    return { modrm: false, regIsReg: false, opcodeReg: true, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  if (op === 0xff) {
    const isJmpCallPush = group === 2 || group === 4 || group === 6;
    return { modrm: true, regIsReg: false, opcodeReg: false, canWiden: !isJmpCallPush, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: !isJmpCallPush };
  }
  return null;
}

function twoByteScalarPrefixShape(op2: number, f3: boolean): OraclePrefixShape | null {
  if (f3) {
    if (op2 === 0xb8 || op2 === 0xbc || op2 === 0xbd) {
      return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
    }
    return null;
  }
  if (op2 === 0x05 || op2 === 0x01 || op2 === 0xa2 || op2 === 0xae || (op2 >= 0x80 && op2 <= 0x8f)) {
    return { modrm: false, regIsReg: false, opcodeReg: false, canWiden: false, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op2 === 0x1f) {
    return { modrm: true, regIsReg: false, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  if (op2 >= 0xc8 && op2 <= 0xcf) {
    return { modrm: false, regIsReg: false, opcodeReg: true, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op2 >= 0x90 && op2 <= 0x9f) {
    return { modrm: true, regIsReg: false, opcodeReg: false, canWiden: false, byteReg: false, byteRm: true, byteOpcodeReg: false, allow66Override: false };
  }
  if (op2 === 0xb0 || op2 === 0xc0) {
    return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: false, byteReg: true, byteRm: true, byteOpcodeReg: false, allow66Override: false };
  }
  if (op2 === 0xba) {
    return { modrm: true, regIsReg: false, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  if (op2 === 0xc7) {
    return { modrm: true, regIsReg: false, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: false };
  }
  if (op2 === 0xb6 || op2 === 0xbe) {
    return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: true, byteReg: false, byteRm: true, byteOpcodeReg: false, allow66Override: true };
  }
  if (
    (op2 >= 0x40 && op2 <= 0x4f) ||
    op2 === 0xa3 || op2 === 0xa4 || op2 === 0xa5 || op2 === 0xab ||
    op2 === 0xac || op2 === 0xad || op2 === 0xaf || op2 === 0xb1 ||
    op2 === 0xb3 || op2 === 0xb7 || op2 === 0xbb || op2 === 0xbc ||
    op2 === 0xbd || op2 === 0xbf || op2 === 0xc1
  ) {
    return { modrm: true, regIsReg: true, opcodeReg: false, canWiden: true, byteReg: false, byteRm: false, byteOpcodeReg: false, allow66Override: true };
  }
  return null;
}

function validateScalar66AndRex(
  bytes: readonly number[],
  offset: number,
  opcodeAt: number,
  modrmAt: number,
  rex: Rex,
  shape: OraclePrefixShape,
  is1ByteNop: boolean,
): string | null {
  if (rex.op16) {
    const isCanonical66Nop =
      is1ByteNop && !rex.present && !rex.f2 && !rex.f3 && !rex.lock && !rex.extraOp16 && !rex.csSeg && opcodeAt === offset + 1;
    if (!isCanonical66Nop) {
      if (!shape.allow66Override) {
        return "a 66 prefix is not allowed on this instruction";
      }
      if (rex.w) {
        return "a 66 prefix combined with REX.W is redundant";
      }
    }
  }
  if (!rex.present) return null;
  if (
    is1ByteNop &&
    rex.w && !rex.r && !rex.x && !rex.b &&
    !rex.op16 && !rex.f2 && !rex.f3 && !rex.lock && !rex.csSeg &&
    opcodeAt === offset + 1
  ) {
    return null;
  }
  const modrm = shape.modrm && modrmAt < bytes.length ? (bytes[modrmAt] as number) : -1;
  const mod = modrm < 0 ? 0 : modrm >> 6;
  const rmLow = modrm < 0 ? 0 : modrm & 7;
  const regLow = modrm < 0 ? 0 : (modrm >> 3) & 7;
  let hasSib = false;
  let hasBaseReg = false;
  if (modrm >= 0 && mod !== 3) {
    if (rmLow === 4 && modrmAt + 1 < bytes.length) {
      hasSib = true;
      const sibByte = bytes[modrmAt + 1] as number;
      hasBaseReg = !((sibByte & 7) === 5 && mod === 0);
    } else if (!(mod === 0 && rmLow === 5)) {
      hasBaseReg = true;
    }
  }
  const rmIsReg = modrm >= 0 && mod === 3;
  const opByte = bytes[opcodeAt] as number;
  const opcodeRegLow = opByte & 7;
  const unusedBit =
    (rex.w && !shape.canWiden) ||
    (rex.r && !shape.regIsReg) ||
    (rex.x && !hasSib) ||
    (rex.b && !(shape.opcodeReg || rmIsReg || hasBaseReg));
  if (unusedBit) {
    return "a set bit of the REX prefix changes nothing about this instruction";
  }
  if (!rex.w && !rex.r && !rex.x && !rex.b) {
    const renamesByte =
      (shape.byteReg && shape.regIsReg && regLow >= 4) ||
      (shape.byteRm && rmIsReg && rmLow >= 4) ||
      (shape.byteOpcodeReg && opcodeRegLow >= 4);
    if (!renamesByte) {
      return "the REX prefix changes nothing about this instruction";
    }
  }
  return null;
}

function isTwoByteLockable(op2: number, modrm: number): boolean {
  if (modrm < 0 || (modrm >> 6) === 3) return false;
  if (op2 === 0xab || op2 === 0xb3 || op2 === 0xbb || op2 === 0xb0 || op2 === 0xb1 || op2 === 0xc0 || op2 === 0xc1) {
    return true;
  }
  if (op2 === 0xba) {
    const group = (modrm >> 3) & 7;
    return group >= 5;
  }
  if (op2 === 0xc7) {
    const group = (modrm >> 3) & 7;
    return group === 1;
  }
  return false;
}

function isOneByteLockable(op: number, modrm: number): boolean {
  if (modrm < 0 || (modrm >> 6) === 3) return false;
  if (op <= 0x31 && ((op & 7) === 0 || (op & 7) === 1)) {
    return true;
  }
  const group = (modrm >> 3) & 7;
  if (op === 0x80 || op === 0x81 || op === 0x83) {
    return group !== 7;
  }
  if (op === 0xf6 || op === 0xf7) {
    return group === 2 || group === 3;
  }
  if (op === 0xfe || op === 0xff) {
    return group === 0 || group === 1;
  }
  return false;
}

/** Decodes one instruction at `offset`. */
function decodeAt(bytes: readonly number[], offset: number): InsnOrFailure {
  const cur: Cursor = { bytes, pos: offset };
  const rex: Rex = {
    present: false,
    w: false,
    r: false,
    x: false,
    b: false,
    op16: false,
    f3: false,
    f2: false,
    lock: false,
  };

  while (need(cur, 1)) {
    const byte = bytes[cur.pos] as number;
    if (byte === 0x66) {
      if (rex.present) {
        return fail(cur, offset, "the 66 prefix is repeated or follows REX");
      }
      if (cur.pos - offset >= 14) {
        return fail(cur, offset, "instruction exceeds 15-byte x86-64 limit");
      }
      if (rex.op16) {
        rex.extraOp16 = true;
      } else {
        rex.op16 = true;
      }
      cur.pos += 1;
      continue;
    }
    if (byte === 0x2e) {
      if (rex.present || rex.f3 || rex.f2 || rex.lock) {
        return fail(cur, offset, "segment prefix is not allowed");
      }
      if (cur.pos - offset >= 14) {
        return fail(cur, offset, "instruction exceeds 15-byte x86-64 limit");
      }
      rex.csSeg = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0x3e) {
      if (rex.notrack || rex.present || rex.csSeg || rex.segPrefix !== undefined || rex.lock) {
        return fail(cur, offset, "segment prefix is not allowed");
      }
      if (cur.pos - offset >= 14) {
        return fail(cur, offset, "instruction exceeds 15-byte x86-64 limit");
      }
      rex.notrack = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0x64 || byte === 0x65) {
      if (rex.present || rex.csSeg || rex.segPrefix !== undefined) {
        return fail(cur, offset, "segment prefix is not allowed");
      }
      if (cur.pos - offset >= 14) {
        return fail(cur, offset, "instruction exceeds 15-byte x86-64 limit");
      }
      rex.segPrefix = byte === 0x64 ? "fs" : "gs";
      cur.pos += 1;
      continue;
    }
    if (byte === 0x67) {
      if (rex.addr32 || rex.present || rex.f3 || rex.f2 || rex.lock || rex.csSeg) {
        return fail(cur, offset, "address-size prefix is not allowed");
      }
      rex.addr32 = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0xf3) {
      if (rex.f3 || rex.f2 || rex.present) {
        return fail(cur, offset, "the f3 prefix is repeated or follows REX");
      }
      rex.f3 = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0xf2) {
      if (rex.f2 || rex.f3 || rex.present) {
        return fail(cur, offset, "the f2 prefix is repeated or follows REX");
      }
      rex.f2 = true;
      cur.pos += 1;
      continue;
    }
    if (byte === 0xf0) {
      if (rex.lock || rex.present) {
        return fail(cur, offset, "the f0 prefix is repeated or follows REX");
      }
      rex.lock = true;
      cur.pos += 1;
      continue;
    }
    if (byte >= 0x40 && byte <= 0x4f) {
      if (rex.present) {
        return fail(cur, offset, "the REX prefix is repeated");
      }
      rex.present = true;
      rex.w = (byte & 8) !== 0;
      rex.r = (byte & 4) !== 0;
      rex.x = (byte & 2) !== 0;
      rex.b = (byte & 1) !== 0;
      cur.pos += 1;
      continue;
    }
    break;
  }

  if (!need(cur, 1)) {
    return fail(cur, offset, "truncated instruction");
  }
  const opcodeAt = cur.pos;
  const op = bytes[cur.pos] as number;
  cur.pos += 1;

  if (rex.notrack) {
    const modrm = cur.pos < bytes.length ? (bytes[cur.pos] as number) : -1;
    const regField = modrm >= 0 ? ((modrm >> 3) & 7) : -1;
    if (op !== 0xff || (regField !== 2 && regField !== 4)) {
      return fail(cur, offset, "segment prefix is not allowed");
    }
  }
  if ((rex.extraOp16 || rex.csSeg) && !(op === 0x0f && cur.pos < bytes.length && bytes[cur.pos] === 0x1f)) {
    return fail(cur, offset, rex.extraOp16 ? "the 66 prefix is repeated or follows REX" : "segment prefix is not allowed");
  }
  if (rex.addr32 && op !== 0x8d) {
    return fail(cur, offset, "address-size prefix is only decoded on lea");
  }
  const is16BitBitCount =
    op === 0x0f &&
    cur.pos < bytes.length &&
    (bytes[cur.pos] === 0xb8 || bytes[cur.pos] === 0xbc || bytes[cur.pos] === 0xbd);
  if (rex.f3 && rex.op16 && !(is16BitBitCount || op === 0xa5 || op === 0xa7 || op === 0xab || op === 0xad || op === 0xaf)) {
    return fail(cur, offset, "the 66 prefix is repeated or follows REX");
  }

  // 62 begins an EVEX encoding, and c4 and c5 begin a VEX encoding. None of them may
  // follow a legacy prefix or a REX byte.
  if (op === 0xc5 || op === 0xc4 || op === 0x62) {
    if (rex.op16 || rex.f3 || rex.f2 || rex.present || rex.lock) {
      return fail(cur, offset, "a legacy prefix or REX byte before a VEX or EVEX encoding is not valid");
    }
    return decodeVectorOracle(cur, offset, op, rex.segPrefix);
  }

  if (op === 0x0f) {
    return decodeTwoByteForm(cur, offset, rex);
  }
  if (rex.f3 || rex.f2) {
    if (rex.lock) {
      return fail(cur, offset, "lock prefix is not allowed with rep/repne");
    }
    if (op === 0x90) {
      if (!rex.f3 || rex.op16 || rex.present) {
        return fail(cur, offset, "pause is encoded as f3 90 only");
      }
      return finish(cur, offset, "pause", "");
    }
    const base = STRING_FORMS.get(op);
    if (base === undefined) {
      return fail(cur, offset, "the rep prefix is not a form this decoder knows here");
    }
    const byteOp = op === 0xa4 || op === 0xa6 || op === 0xaa || op === 0xac || op === 0xae;
    const width = byteOp ? 1 : widthBytes(rex);
    const suffix = width === 1 ? "b" : width === 2 ? "w" : width === 4 ? "d" : "q";
    if (rex.f2 && op !== 0xa6 && op !== 0xa7 && op !== 0xae && op !== 0xaf) {
      return fail(cur, offset, "the f2 prefix is only decoded on the compare and scan forms");
    }
    return finish(cur, offset, base + suffix, "");
  }

  const legacy = NOT_IN_LONG_MODE.get(op);
  if (legacy !== undefined) {
    const hex = op < 16 ? "0" + op.toString(16) : op.toString(16);
    return fail(cur, offset, "opcode 0x" + hex + " (" + legacy + ") is not an encoding in 64-bit mode");
  }

  const slot = ONE_BYTE[op];
  const entry = slot === undefined ? null : slot;
  if (entry === null) {
    return fail(cur, offset, "opcode " + op.toString(16) + " is not a form this decoder knows");
  }

  const peekModrm1 = cur.pos < bytes.length ? (bytes[cur.pos] as number) : -1;
  if (rex.lock && !isOneByteLockable(op, peekModrm1)) {
    return fail(cur, offset, "opcode " + op.toString(16) + " cannot carry a lock prefix here");
  }
  const shape1 = oneBytePrefixShape(op, rex.b, peekModrm1);
  if (shape1 !== null) {
    const pfxErr = validateScalar66AndRex(bytes, offset, opcodeAt, opcodeAt + 1, rex, shape1, op === 0x90 && !rex.b);
    if (pfxErr !== null) return fail(cur, offset, pfxErr);
  }

  const size = formSize(rex, entry.size);
  // -1 is an immediate that is a word or a dword by operand size; 2 is one that is
  // also eight bytes when REX.W is set.
  let immCount = entry.imm;
  if (immCount === -1) {
    immCount = size === 2 ? 2 : 4;
  } else if (immCount === 2) {
    immCount = size === 8 ? 8 : size === 2 ? 2 : 4;
  }
  const layout = entry.layout;

  if (layout === "none") {
    // 90+rd is `nop` for rd 0 and `xchg` with the accumulator once REX.B selects a
    // register above rax.
    if (op === 0x90 && rex.b) {
      const reg = nameOf(8 + (op & 7), size, rex.present);
      const acc = nameOf(0, size, rex.present);
      return finish(cur, offset, "xchg", reg + "," + acc);
    }
    if (op === 0xc9 && (rex.op16 || rex.f2 || rex.f3 || rex.lock)) {
      return fail(cur, offset, "leave does not accept operand-size, rep, or lock prefixes");
    }
    return finish(cur, offset, entry.mnemonic, "");
  }
  if (layout === "cbw") {
    const name = rex.w ? "cdqe" : rex.op16 ? "cbw" : "cwde";
    return finish(cur, offset, name, "");
  }
  if (layout === "cdq") {
    const name = rex.w ? "cqo" : rex.op16 ? "cwd" : "cdq";
    return finish(cur, offset, name, "");
  }
  if (layout === "str") {
    const suffix = size === 1 ? "b" : size === 2 ? "w" : size === 4 ? "d" : "q";
    return finish(cur, offset, entry.mnemonic + suffix, "");
  }
  if (layout === "xchg_acc") {
    const reg = nameOf((op & 7) | (rex.b ? 8 : 0), size, rex.present);
    const acc = nameOf(0, size, rex.present);
    return finish(cur, offset, "xchg", reg + "," + acc);
  }
  if (layout === "imm") {
    const imm = readImm(cur, immCount, true);
    if (imm === null) return fail(cur, cur.pos, "truncated immediate");
    return finish(cur, offset, entry.mnemonic, hexNum(imm));
  }
  if (layout === "reg64") {
    const reg = R64[(op & 7) | (rex.b ? 8 : 0)] as string;
    return finish(cur, offset, entry.mnemonic, reg);
  }
  if (layout === "reg8,imm") {
    const reg = nameOf((op & 7) | (rex.b ? 8 : 0), 1, rex.present);
    const imm = readImm(cur, 1, true);
    if (imm === null) return fail(cur, cur.pos, "truncated immediate");
    return finish(cur, offset, entry.mnemonic, reg + "," + hexNum(imm));
  }
  if (layout === "reg,imm") {
    const reg = nameOf((op & 7) | (rex.b ? 8 : 0), size, rex.present);
    if (immCount === 8) {
      // A 64-bit immediate is wider than a JavaScript number, so it is rendered from
      // its bytes rather than from a value.
      const start = cur.pos;
      const readable = readImm(cur, 8, false);
      if (readable === null) return fail(cur, cur.pos, "truncated immediate");
      let text = "0x";
      for (let i = 7; i >= 0; i--) {
        const byte = bytes[start + i] as number;
        text += byte < 16 ? "0" + byte.toString(16) : byte.toString(16);
      }
      return finish(cur, offset, entry.mnemonic, reg + "," + text);
    }
    const imm = readImm(cur, immCount, true);
    if (imm === null) return fail(cur, cur.pos, "truncated immediate");
    return finish(cur, offset, entry.mnemonic, reg + "," + hexNum(imm));
  }
  if (layout === "jcc8" || layout === "jmp8") {
    const rel = readImm(cur, 1, true);
    if (rel === null) return fail(cur, cur.pos, "truncated rel8");
    return finish(cur, offset, entry.mnemonic, hexNum(cur.pos + rel));
  }
  if (layout === "jmp32") {
    const rel = readImm(cur, 4, true);
    if (rel === null) return fail(cur, cur.pos, "truncated rel32");
    return finish(cur, offset, entry.mnemonic, hexNum(cur.pos + rel));
  }
  if (layout === "acc,imm") {
    const reg = nameOf(0, size, rex.present);
    const imm = readImm(cur, immCount, true);
    if (imm === null) return fail(cur, cur.pos, "truncated immediate");
    return finish(cur, offset, entry.mnemonic, reg + "," + hexNum(imm));
  }

  // Every remaining layout starts with a ModRM byte.
  if (entry.mnemonic === "lea") {
    const eff = effective(cur, rex, size);
    if (eff.ok === false) return eff;
    if (eff.value.reg !== null) {
      return fail(cur, offset, "lea with a register source is not encodable");
    }
    const modrm = bytes[opcodeAt + 1] as number;
    const reg = nameOf(((modrm >> 3) & 7) | (rex.r ? 8 : 0), size, rex.present);
    return finish(cur, offset, "lea", reg + "," + eff.value.text);
  }
  if (layout === "reg,m32") {
    if (!rex.w) {
      return fail(cur, offset, "63 without REX.W is arpl, not movsxd");
    }
    const eff = effective(cur, rex, 4);
    if (eff.ok === false) return eff;
    const modrm = bytes[opcodeAt + 1] as number;
    const reg = nameOf(((modrm >> 3) & 7) | (rex.r ? 8 : 0), 8, rex.present);
    return finish(cur, offset, "movsxd", reg + "," + eff.value.text);
  }

  const peekGroup = opcodeAt + 1 < bytes.length ? ((bytes[opcodeAt + 1] as number) >> 3) & 7 : -1;
  const isGroup5JmpOrPush =
    entry.mnemonic === "group5" && (peekGroup === 2 || peekGroup === 4 || peekGroup === 6) && !rex.op16 && !rex.lock;
  const effSize = isGroup5JmpOrPush ? 8 : size;
  const eff = effective(cur, rex, effSize);
  if (eff.ok === false) return eff;
  const modrm = bytes[opcodeAt + 1] as number;
  const group = (modrm >> 3) & 7;
  const reg = nameOf(((modrm >> 3) & 7) | (rex.r ? 8 : 0), effSize, rex.present);

  if (layout === "rm,reg") {
    return finish(cur, offset, entry.mnemonic, eff.value.text + "," + reg);
  }
  if (layout === "reg,rm") {
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text);
  }
  if (layout === "reg,rm,imm") {
    const imm = readImm(cur, immCount, true);
    if (imm === null) return fail(cur, cur.pos, "truncated immediate");
    return finish(cur, offset, entry.mnemonic, reg + "," + eff.value.text + "," + hexNum(imm));
  }
  if (layout === "rm,imm") {
    if (entry.mnemonic === "group1") {
      const name = GROUP1_NAMES[group] as string;
      if (name === "") {
        return fail(cur, opcodeAt, "group-1 /" + String(group) + " is not a form this decoder knows");
      }
      const imm = readImm(cur, immCount, true);
      if (imm === null) return fail(cur, cur.pos, "truncated immediate");
      return finish(cur, offset, name, eff.value.text + "," + hexNum(imm));
    }
    if (entry.mnemonic === "mov" && group !== 0) {
      return fail(cur, opcodeAt, "mov r/m, imm is only encoded as /0");
    }
    const imm = readImm(cur, immCount, true);
    if (imm === null) return fail(cur, cur.pos, "truncated immediate");
    return finish(cur, offset, entry.mnemonic, eff.value.text + "," + hexNum(imm));
  }
  if (layout === "shift,imm" || layout === "shift,one" || layout === "shift,cl") {
    const name = GROUP2_NAMES[group] as string;
    if (name === "") {
      return fail(cur, opcodeAt, "group-2 /" + String(group) + " is not a form this decoder knows");
    }
    let count = "1";
    if (layout === "shift,imm") {
      const imm = readImm(cur, 1, false);
      if (imm === null) return fail(cur, cur.pos, "truncated immediate");
      count = hexNum(imm);
    } else if (layout === "shift,cl") {
      count = "cl";
    }
    return finish(cur, offset, name, eff.value.text + "," + count);
  }
  if (entry.mnemonic === "group3") {
    if (group === 0 || group === 1) {
      const imm = readImm(cur, immCount, true);
      if (imm === null) return fail(cur, cur.pos, "truncated immediate");
      return finish(cur, offset, "test", eff.value.text + "," + hexNum(imm));
    }
    if (group === 2 || group === 3) {
      return finish(cur, offset, group === 2 ? "not" : "neg", eff.value.text);
    }
    const name = GROUP3_NAMES[group] as string;
    if (name !== "") {
      return finish(cur, offset, name, eff.value.text);
    }
    return fail(cur, opcodeAt, "group-3 /" + String(group) + " is not a form this decoder knows");
  }
  if (entry.mnemonic === "pop_rm") {
    if (group !== 0) {
      return fail(cur, opcodeAt, "opcode 8f /" + String(group) + " is not a form this decoder knows");
    }
    return finish(cur, offset, "pop", eff.value.text);
  }
  if (entry.mnemonic === "group4" || entry.mnemonic === "group5") {
    if (entry.mnemonic === "group5" && group === 2 && !rex.op16 && !rex.lock) {
      return finish(cur, offset, "call", eff.value.text);
    }
    if (entry.mnemonic === "group5" && group === 4 && !rex.op16 && !rex.lock) {
      return finish(cur, offset, "jmp", eff.value.text);
    }
    if (entry.mnemonic === "group5" && group === 6 && !rex.op16 && !rex.lock) {
      return finish(cur, offset, "push", eff.value.text);
    }
    if (group !== 0 && group !== 1) {
      return fail(
        cur,
        opcodeAt,
        (entry.mnemonic === "group4" ? "group-4" : "group-5") + " /" + String(group) + " is not a form this decoder knows",
      );
    }
    return finish(cur, offset, group === 0 ? "inc" : "dec", eff.value.text);
  }
  if (layout === "rm") {
    return finish(cur, offset, entry.mnemonic, eff.value.text);
  }
  return fail(cur, offset, "form " + layout + " is not implemented");
}

export type OracleDecodeOneResult = { ok: true; insn: OracleInsn } | OracleDecodeFailure;

/** Decodes a single x86-64 instruction at `offset` inside `bytes` using the independent oracle decoder. */
export function decodeOneWithOracle(bytes: readonly number[], offset: number = 0): OracleDecodeOneResult {
  if (!Number.isInteger(offset) || offset < 0 || offset >= bytes.length) {
    return { ok: false, offset, bytesHex: "", message: "offset out of range" };
  }
  const result = decodeAt(bytes, offset);
  if (result.ok === false) {
    return result;
  }
  if (result.insn.length <= 0) {
    return { ok: false, offset, bytesHex: sliceHex(bytes, offset, offset + 8), message: "zero-length instruction" };
  }
  for (let pi = offset; pi < offset + result.insn.length; pi++) {
    const pb = bytes[pi] as number;
    if (pb === 0x64 || pb === 0x65) {
      if (result.insn.operands.indexOf("[") < 0) {
        return {
          ok: false,
          offset,
          bytesHex: sliceHex(bytes, offset, offset + result.insn.length),
          message: "segment prefix requires a memory operand",
        };
      }
      break;
    }
    if (pb !== 0x66 && pb !== 0x67 && pb !== 0xf0 && pb !== 0xf2 && pb !== 0xf3 && pb !== 0x2e) {
      break;
    }
  }
  return result;
}

export function decodeWithOracle(bytes: readonly number[]): OracleDecodeResult {
  const insns: OracleInsn[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const result = decodeOneWithOracle(bytes, offset);
    if (result.ok === false) {
      return result;
    }
    insns.push(result.insn);
    offset += result.insn.length;
  }
  return { ok: true, insns };
}
