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
import { sliceHex } from "./bytes.ts";

export type OracleInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
};

export type OracleDecodeFailure = {
  ok: false;
  offset: number;
  bytesHex: string;
  message: string;
};

export type OracleDecodeResult = { ok: true; insns: OracleInsn[] } | OracleDecodeFailure;

type InsnOrFailure = { ok: true; insn: OracleInsn } | OracleDecodeFailure;
type EffOrFailure = { ok: true; value: Effective } | OracleDecodeFailure;

export const ORACLE_NAME = "builtin-x64";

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
  map[0x90] = form("nop", "none", 1, 0);
  map[0x99] = form("cdq", "cdq", 1, 0);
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
 * pusha and popa (60, 61), bound (62), the byte form of group 1 (82), far call (9a),
 * les and lds (c4, c5), aam, aad, and salc (d4, d5, d6), and far jump (ea). In 64-bit
 * mode 62, c4, and c5 begin a prefix, which this decoder does not take either. A byte
 * the CPU traps on must fail to decode, or a leaf could carry a deliberate trap and
 * still get a verified verdict.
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
    { op: 0x62, name: "bound" },
    { op: 0x82, name: "the byte form of group 1" },
    { op: 0x9a, name: "far call" },
    { op: 0xc4, name: "les" },
    { op: 0xc5, name: "lds" },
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
const GROUP1_NAMES: readonly string[] = ["add", "or", "", "", "and", "sub", "xor", "cmp"];

/** The group-2 shift mnemonics, by the ModRM /reg field. */
const GROUP2_NAMES: readonly string[] = ["", "", "", "", "shl", "shr", "", "sar"];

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
function effective(cur: Cursor, rex: Rex, size: number): EffOrFailure {
  const at = cur.pos;
  if (!need(cur, 1)) {
    return fail(cur, at, "truncated ModRM byte");
  }
  const byte = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  const mod = byte >> 6;
  const regIndex = ((byte >> 3) & 7) | (rex.r ? 8 : 0);
  const rmIndex = (byte & 7) | (rex.b ? 8 : 0);
  if (mod === 3) {
    const reg = nameOf(rmIndex, size, rex.present);
    return { ok: true, value: { text: reg, reg, size } };
  }
  let base: string | null = null;
  let index: string | null = null;
  let scale = 1;
  let disp = 0;
  let rip = false;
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
      index = R64[indexLow | (rex.x ? 8 : 0)] as string;
    }
    const baseLow = sib & 7;
    if (baseLow === 5 && mod === 0) {
      const value = little(cur, 4, true);
      if (value === null) {
        return fail(cur, cur.pos, "truncated disp32");
      }
      disp = value;
    } else {
      base = R64[baseLow | (rex.b ? 8 : 0)] as string;
    }
  } else if (mod === 0 && rmLow === 5) {
    rip = true;
    const value = little(cur, 4, true);
    if (value === null) {
      return fail(cur, cur.pos, "truncated disp32");
    }
    disp = value;
  } else {
    base = R64[rmLow | (rex.b ? 8 : 0)] as string;
  }
  if (mod === 1) {
    const value = little(cur, 1, true);
    if (value === null) {
      return fail(cur, cur.pos, "truncated disp8");
    }
    disp = value;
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
  return { ok: true, value: { text: sizeText(size) + "[" + text + "]", reg: null, size } };
}

function readImm(cur: Cursor, count: number, signed: boolean): number | null {
  return little(cur, count, signed);
}

/** The two-byte opcode map (0f xx). Every entry is a form or a named refusal. */
function decodeTwoByteForm(cur: Cursor, offset: number, rex: Rex): InsnOrFailure {
  if (!need(cur, 1)) {
    return fail(cur, offset, "truncated two-byte opcode");
  }
  const at = cur.pos;
  const op2 = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  const size = widthBytes(rex);

  // syscall is a two-byte, operand-free form. The leaf profile refuses it, because a
  // leaf never issues a raw system call, but the catalog's audited syscall routines do.
  if (op2 === 0x05) {
    return finish(cur, offset, "syscall", "");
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

/** Decodes one instruction at `offset`. */
function decodeAt(bytes: readonly number[], offset: number): InsnOrFailure {
  const cur: Cursor = { bytes, pos: offset };
  const rex: Rex = { present: false, w: false, r: false, x: false, b: false, op16: false };

  while (need(cur, 1)) {
    const byte = bytes[cur.pos] as number;
    if (byte === 0x66) {
      if (rex.op16 || rex.present) {
        return fail(cur, offset, "the 66 prefix is repeated or follows REX");
      }
      rex.op16 = true;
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

  if (op === 0x0f) {
    return decodeTwoByteForm(cur, offset, rex);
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
    return finish(cur, offset, entry.mnemonic, "");
  }
  if (layout === "cdq") {
    const name = rex.w ? "cqo" : rex.op16 ? "cwd" : "cdq";
    return finish(cur, offset, name, "");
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
    const modrm = bytes[opcodeAt + 1] as number;
    const reg = nameOf(((modrm >> 3) & 7) | (rex.r ? 8 : 0), size, rex.present);
    return finish(cur, offset, "lea", reg + "," + eff.value.text);
  }
  if (layout === "reg,m32") {
    const eff = effective(cur, rex, 4);
    if (eff.ok === false) return eff;
    const modrm = bytes[opcodeAt + 1] as number;
    const reg = nameOf(((modrm >> 3) & 7) | (rex.r ? 8 : 0), 8, rex.present);
    return finish(cur, offset, "movsxd", reg + "," + eff.value.text);
  }

  const eff = effective(cur, rex, size);
  if (eff.ok === false) return eff;
  const modrm = bytes[opcodeAt + 1] as number;
  const group = (modrm >> 3) & 7;
  const reg = nameOf(((modrm >> 3) & 7) | (rex.r ? 8 : 0), size, rex.present);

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
  if (entry.mnemonic === "group4" || entry.mnemonic === "group5") {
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

export function decodeWithOracle(bytes: readonly number[]): OracleDecodeResult {
  const insns: OracleInsn[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const result = decodeAt(bytes, offset);
    if (result.ok === false) {
      return result;
    }
    const insn = result.insn;
    if (insn.length <= 0) {
      return { ok: false, offset, bytesHex: sliceHex(bytes, offset, offset + 8), message: "zero-length instruction" };
    }
    insns.push(insn);
    offset += insn.length;
  }
  return { ok: true, insns };
}
